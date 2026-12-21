#!/usr/bin/env python
#
# DNS-01 providers for acme-esxi. Released under the GNU GPLv3 License.
#
# Standard library only, compatible with Python 3.5+ (ESXi's bundled Python).
#
# Providers:
#   hook     Run a user script:  <script> add|del <fqdn> <value>
#   acme-dns Update an acme-dns server (https://github.com/joohoi/acme-dns);
#            _acme-challenge.<host> must be a CNAME to the acme-dns subdomain.
#   rfc2136  Dynamic DNS UPDATE (RFC 2136) signed with TSIG (RFC 8945), for
#            BIND, Knot, PowerDNS, Technitium and similar servers.
#
# Secrets are read from the environment, never from the command line:
#   ACMEDNS_PASSWORD, RFC2136_TSIG_SECRET
"""DNS-01 challenge providers (hook, acme-dns, RFC 2136 + TSIG)."""

import base64
import binascii
import hashlib
import hmac
import json
import os
import random
import socket
import ssl
import struct
import subprocess
import time
from urllib.request import Request, urlopen

TYPE_SOA, TYPE_CNAME, TYPE_TXT, TYPE_TSIG = 6, 5, 16, 250
CLASS_IN, CLASS_NONE, CLASS_ANY = 1, 254, 255
OPCODE_QUERY, OPCODE_UPDATE = 0, 5
RCODES = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN",
          7: "YXRRSET", 8: "NXRRSET", 9: "NOTAUTH", 10: "NOTZONE"}
TSIG_ERRORS = {16: "BADSIG", 17: "BADKEY", 18: "BADTIME", 22: "BADTRUNC"}
TSIG_ALGORITHMS = {
    "hmac-sha256": hashlib.sha256,
    "hmac-sha384": hashlib.sha384,
    "hmac-sha512": hashlib.sha512,
}
TSIG_FUDGE = 300


class DnsError(Exception):
    pass


# --- DNS wire format -------------------------------------------------------------

def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("ascii")
        if len(raw) > 63:
            raise DnsError("DNS label too long: {0!r}".format(label))
        out += struct.pack("!B", len(raw)) + raw
    return out + b"\x00"


def decode_name(msg, offset):
    """Return (name, offset after the name), following compression pointers."""
    labels, end, jumps = [], None, 0
    while True:
        if offset >= len(msg):
            raise DnsError("truncated name")
        length = msg[offset]
        if length & 0xC0 == 0xC0:
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | msg[offset + 1]
            jumps += 1
            if jumps > 64:
                raise DnsError("name compression loop")
            continue
        offset += 1
        if length == 0:
            break
        labels.append(msg[offset:offset + length].decode("ascii"))
        offset += length
    return ".".join(labels) + ".", (end if end is not None else offset)


def txt_rdata(value):
    raw = value.encode("ascii")
    if len(raw) > 255:
        raise DnsError("TXT value too long")
    return struct.pack("!B", len(raw)) + raw


def parse_message(msg):
    """Parse header and resource records. Returns a dict with sections and RR offsets."""
    if len(msg) < 12:
        raise DnsError("short DNS message")
    msg_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", msg[:12])
    offset = 12
    for _ in range(qd):
        _, offset = decode_name(msg, offset)
        offset += 4
    sections = {"answer": [], "authority": [], "additional": []}
    for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
        for _ in range(count):
            start = offset
            name, offset = decode_name(msg, offset)
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", msg[offset:offset + 10])
            offset += 10
            sections[section].append({"name": name, "type": rtype, "class": rclass, "ttl": ttl,
                                      "rdata_offset": offset, "rdlen": rdlen, "start": start})
            offset += rdlen
    return {"id": msg_id, "flags": flags, "rcode": flags & 0xF, "counts": (qd, an, ns, ar), **sections}


def txt_strings(msg, rr):
    """Decode a TXT record's character-strings and join them."""
    data = msg[rr["rdata_offset"]:rr["rdata_offset"] + rr["rdlen"]]
    out, i = b"", 0
    while i < len(data):
        n = data[i]
        out += data[i + 1:i + 1 + n]
        i += 1 + n
    return out.decode("ascii", "replace")


# --- TSIG (RFC 8945) ---------------------------------------------------------------

class TsigKey(object):
    def __init__(self, name, secret_b64, algorithm="hmac-sha256"):
        algorithm = algorithm.lower().rstrip(".")
        if algorithm not in TSIG_ALGORITHMS:
            raise DnsError("unsupported TSIG algorithm {0!r} (use {1})".format(
                algorithm, ", ".join(sorted(TSIG_ALGORITHMS))))
        try:
            self.secret = base64.b64decode(secret_b64.strip(), validate=True)
        except (binascii.Error, ValueError):
            raise DnsError("TSIG secret is not valid base64")
        self.name = name.lower().rstrip(".") + "."
        self.algorithm = algorithm + "."
        self.digest = TSIG_ALGORITHMS[algorithm]

    def _variables(self, time_signed, fudge, error=0, other=b""):
        return (encode_name(self.name) + struct.pack("!HI", CLASS_ANY, 0) + encode_name(self.algorithm)
                + struct.pack("!HIH", time_signed >> 32, time_signed & 0xFFFFFFFF, fudge)
                + struct.pack("!HH", error, len(other)) + other)

    def sign(self, msg, time_signed=None):
        """Append a TSIG record to msg. Returns (signed message, request MAC)."""
        time_signed = int(time.time()) if time_signed is None else time_signed
        mac = hmac.new(self.secret, msg + self._variables(time_signed, TSIG_FUDGE), self.digest).digest()
        msg_id = struct.unpack("!H", msg[:2])[0]
        rdata = (encode_name(self.algorithm)
                 + struct.pack("!HIH", time_signed >> 32, time_signed & 0xFFFFFFFF, TSIG_FUDGE)
                 + struct.pack("!H", len(mac)) + mac + struct.pack("!HHH", msg_id, 0, 0))
        rr = encode_name(self.name) + struct.pack("!HHIH", TYPE_TSIG, CLASS_ANY, 0, len(rdata)) + rdata
        arcount = struct.unpack("!H", msg[10:12])[0]
        return msg[:10] + struct.pack("!H", arcount + 1) + msg[12:] + rr, mac

    def verify(self, response, request_mac):
        """Check the TSIG on a response; raise DnsError if it is missing or wrong."""
        parsed = parse_message(response)
        tsigs = [rr for rr in parsed["additional"] if rr["type"] == TYPE_TSIG]
        if not tsigs:
            raise DnsError("response is not TSIG-signed ({0})".format(RCODES.get(parsed["rcode"], parsed["rcode"])))
        rr = tsigs[-1]
        off = rr["rdata_offset"]
        algorithm, off = decode_name(response, off)
        hi, lo, fudge, mac_len = struct.unpack("!HIHH", response[off:off + 10])
        off += 10
        mac = response[off:off + mac_len]
        off += mac_len
        _orig_id, error, other_len = struct.unpack("!HHH", response[off:off + 6])
        other = response[off + 6:off + 6 + other_len]
        if error:
            raise DnsError("server rejected TSIG: {0}".format(TSIG_ERRORS.get(error, error)))
        if algorithm.lower() != self.algorithm:
            raise DnsError("response signed with unexpected algorithm {0}".format(algorithm))
        qd, an, ns, ar = parsed["counts"]
        unsigned = response[:10] + struct.pack("!H", ar - 1) + response[12:rr["start"]]
        expected = hmac.new(self.secret,
                            struct.pack("!H", len(request_mac)) + request_mac + unsigned
                            + self._variables((hi << 32) | lo, fudge, error, other),
                            self.digest).digest()
        if not hmac.compare_digest(mac, expected):
            raise DnsError("response TSIG signature does not verify")


# --- Transport ---------------------------------------------------------------------

def exchange(msg, server, port=53, protocol="udp", timeout=10):
    family, socktype, proto, _, addr = socket.getaddrinfo(
        server, port, 0, socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM)[0]
    sock = socket.socket(family, socktype, proto)
    sock.settimeout(timeout)
    try:
        if protocol == "udp":
            sock.sendto(msg, addr)
            while True:
                data, _ = sock.recvfrom(65535)
                if data[:2] == msg[:2]:
                    break
            if struct.unpack("!H", data[2:4])[0] & 0x0200:  # TC bit: retry over TCP
                return exchange(msg, server, port, "tcp", timeout)
            return data
        sock.connect(addr)
        sock.sendall(struct.pack("!H", len(msg)) + msg)
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        return _recv_exact(sock, length)
    except socket.timeout:
        raise DnsError("no answer from {0}:{1} over {2}".format(server, port, protocol))
    finally:
        sock.close()


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise DnsError("connection closed by DNS server")
        buf += chunk
    return buf


def build_query(name, rtype, msg_id=None):
    msg_id = random.randrange(65536) if msg_id is None else msg_id
    return (struct.pack("!HHHHHH", msg_id, OPCODE_QUERY << 11, 1, 0, 0, 0)
            + encode_name(name) + struct.pack("!HH", rtype, CLASS_IN))


def build_update(zone, records, msg_id=None):
    """records: list of (name, class, ttl, rdata) for TXT RRs."""
    msg_id = random.randrange(65536) if msg_id is None else msg_id
    msg = struct.pack("!HHHHHH", msg_id, OPCODE_UPDATE << 11, 1, 0, len(records), 0)
    msg += encode_name(zone) + struct.pack("!HH", TYPE_SOA, CLASS_IN)
    for name, rclass, ttl, rdata in records:
        msg += encode_name(name) + struct.pack("!HHIH", TYPE_TXT, rclass, ttl, len(rdata)) + rdata
    return msg


# --- Providers ---------------------------------------------------------------------

def tls_context():
    """Verify servers against $SSL_CERT_FILE only (when set), with TLS 1.2 or later."""
    ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)
    if hasattr(ssl, "TLSVersion"):  # Python 3.7+
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # novermin (guarded by hasattr)
    else:
        ctx.options |= ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    return ctx


REDACTED_SETTINGS = ("EAB_HMAC_KEY", "ACMEDNS_PASSWORD", "RFC2136_TSIG_SECRET")


def redact(text, env=None):
    """Replace the values of secret settings in text."""
    env = os.environ if env is None else env
    for name in REDACTED_SETTINGS:
        value = env.get(name) or ""
        if len(value) < 4:  # too short to tell apart from ordinary text
            continue
        # Copy the text around each match; the secret itself never reaches the output.
        marker, parts, start = "[redacted {0}]".format(name), [], 0
        index = text.find(value)
        while index >= 0:
            parts.extend((text[start:index], marker))
            start = index + len(value)
            index = text.find(value, start)
        parts.append(text[start:])
        text = "".join(parts)
    return text


class HookProvider(object):
    """Runs /bin/sh <script> add|del <fqdn> <value>; the script must exit 0 on success.

    Through /bin/sh, so the script needs no execute bit and still runs on ESXi 8
    with execInstalledOnly, which only lets files installed from VIBs execute.
    """

    def __init__(self, script):
        if not script:
            raise DnsError("DNS_HOOK is not set")
        self.script = script

    def _run(self, action, fqdn, value):
        rc = subprocess.call(["/bin/sh", self.script, action, fqdn, value])
        if rc != 0:
            raise DnsError("DNS hook {0} {1} failed with exit code {2}".format(self.script, action, rc))

    def add(self, fqdn, value):
        self._run("add", fqdn, value)

    def remove(self, fqdn, value):
        self._run("del", fqdn, value)

    def wait(self, fqdn, value, timeout):
        pass  # the hook is responsible for waiting until the record is live


class AcmeDnsProvider(object):
    """acme-dns keeps the two most recent TXT values, so up to two names per registration."""

    def __init__(self, url, username, password, subdomain):
        missing = [k for k, v in (("ACMEDNS_URL", url), ("ACMEDNS_USERNAME", username),
                                  ("ACMEDNS_PASSWORD", password), ("ACMEDNS_SUBDOMAIN", subdomain)) if not v]
        if missing:
            raise DnsError("acme-dns needs " + ", ".join(missing))
        if not url.startswith("https://"):
            raise DnsError("ACMEDNS_URL must be https:// (the password is sent with every update)")
        self.url, self.username, self.password, self.subdomain = url.rstrip("/"), username, password, subdomain
        self.count = 0

    def add(self, fqdn, value):
        self.count += 1
        if self.count > 2:
            raise DnsError("acme-dns holds at most two TXT values; use one registration per two names")
        body = json.dumps({"subdomain": self.subdomain, "txt": value}).encode("utf8")
        req = Request(self.url + "/update", data=body, headers={
            "X-Api-User": self.username, "X-Api-Key": self.password,
            "Content-Type": "application/json", "User-Agent": "acme-esxi"})
        try:
            urlopen(req, timeout=30, context=tls_context()).read()
        except IOError as e:
            detail = e.read().decode("utf8", "replace") if hasattr(e, "read") else str(e)
            raise DnsError("acme-dns update failed: {0} {1}".format(getattr(e, "code", ""), detail).strip())

    def remove(self, fqdn, value):
        pass  # acme-dns replaces old values on the next update

    def wait(self, fqdn, value, timeout):
        pass


class Rfc2136Provider(object):
    def __init__(self, server, key, zone=None, port=53, protocol="udp", ttl=60):
        if not server:
            raise DnsError("RFC2136_SERVER is not set")
        if protocol not in ("udp", "tcp"):
            raise DnsError("RFC2136_PROTOCOL must be udp or tcp")
        self.server, self.key, self.port, self.protocol, self.ttl = server, key, int(port), protocol, ttl
        self.zone = zone.rstrip(".") + "." if zone else None

    def _exchange(self, msg):
        return exchange(msg, self.server, self.port, self.protocol)

    def find_zone(self, fqdn):
        """Zone apex for fqdn, from the SOA the server returns in answer or authority."""
        if self.zone:
            return self.zone
        resp = self._exchange(build_query(fqdn, TYPE_SOA))
        parsed = parse_message(resp)
        for rr in parsed["answer"] + parsed["authority"]:
            if rr["type"] == TYPE_SOA:
                self.zone = rr["name"]
                return self.zone
        raise DnsError("could not determine the zone for {0}; set RFC2136_ZONE".format(fqdn))

    def _update(self, fqdn, rclass, ttl, value):
        zone = self.find_zone(fqdn)
        signed, mac = self.key.sign(build_update(zone, [(fqdn, rclass, ttl, txt_rdata(value))]))
        resp = self._exchange(signed)
        rcode = parse_message(resp)["rcode"]
        failed = "DNS update for {0} in zone {1} failed".format(fqdn, zone)
        try:
            self.key.verify(resp, mac)
        except DnsError as e:
            if "rejected TSIG" in str(e):
                raise DnsError("{0}: {1} (check RFC2136_TSIG_NAME, RFC2136_TSIG_SECRET and the server clock)".format(failed, e))
            if rcode:
                raise DnsError("{0}: {1}".format(failed, RCODES.get(rcode, rcode)))
            raise
        if rcode:
            hint = " (is the key allowed to update this zone? set RFC2136_ZONE if detection picked the wrong one)" if rcode in (5, 9, 10) else ""
            raise DnsError("{0}: {1}{2}".format(failed, RCODES.get(rcode, rcode), hint))

    def add(self, fqdn, value):
        self._update(fqdn, CLASS_IN, self.ttl, value)

    def remove(self, fqdn, value):
        self._update(fqdn, CLASS_NONE, 0, value)

    def check_key(self, zone):
        """Send a TSIG-signed SOA query, so a wrong key fails here instead of mid-renewal."""
        signed, mac = self.key.sign(build_query(zone, TYPE_SOA))
        try:
            self.key.verify(self._exchange(signed), mac)
        except DnsError as e:
            raise DnsError("{0} did not accept TSIG key {1}: {2} (check RFC2136_TSIG_NAME, RFC2136_TSIG_SECRET "
                           "and the server clock)".format(self.server, self.key.name.rstrip("."), e))

    def lookup_txt(self, fqdn):
        resp = self._exchange(build_query(fqdn, TYPE_TXT))
        parsed = parse_message(resp)
        return [txt_strings(resp, rr) for rr in parsed["answer"] if rr["type"] == TYPE_TXT]

    def wait(self, fqdn, value, timeout):
        deadline = time.time() + timeout
        while value not in self.lookup_txt(fqdn):
            if time.time() > deadline:
                raise DnsError("TXT record for {0} not visible on {1} after {2}s".format(fqdn, self.server, timeout))
            time.sleep(1)


def provider_from_env(env=None):
    """Build the provider named by DNS_PROVIDER from environment settings."""
    env = os.environ if env is None else env
    name = env.get("DNS_PROVIDER", "")
    if name == "hook":
        return HookProvider(env.get("DNS_HOOK", ""))
    if name == "acme-dns":
        return AcmeDnsProvider(env.get("ACMEDNS_URL", ""), env.get("ACMEDNS_USERNAME", ""),
                               env.get("ACMEDNS_PASSWORD", ""), env.get("ACMEDNS_SUBDOMAIN", ""))
    if name == "rfc2136":
        for k in ("RFC2136_TSIG_NAME", "RFC2136_TSIG_SECRET"):
            if not env.get(k):
                raise DnsError("rfc2136 needs " + k)
        key = TsigKey(env["RFC2136_TSIG_NAME"], env["RFC2136_TSIG_SECRET"],
                      env.get("RFC2136_TSIG_ALGORITHM") or "hmac-sha256")
        return Rfc2136Provider(env.get("RFC2136_SERVER", ""), key, env.get("RFC2136_ZONE") or None,
                               env.get("RFC2136_PORT") or 53, env.get("RFC2136_PROTOCOL") or "udp")
    raise DnsError("DNS_PROVIDER must be hook, acme-dns or rfc2136 (got {0!r})".format(name))


def check(names, env=None):
    """Validate provider settings and reach the provider without changing DNS."""
    env = os.environ if env is None else env
    provider = provider_from_env(env)
    if isinstance(provider, HookProvider):
        if not (os.path.isfile(provider.script) and os.access(provider.script, os.R_OK)):
            raise DnsError("DNS_HOOK {0} is not a readable file".format(provider.script))
        return "hook {0} is readable (run with /bin/sh)".format(provider.script)
    if isinstance(provider, AcmeDnsProvider):
        if len(names) > 2:
            raise DnsError("acme-dns holds at most two TXT values but {0} names are configured".format(len(names)))
        try:
            urlopen(Request(provider.url + "/health", headers={"User-Agent": "acme-esxi"}), timeout=30,
                    context=tls_context()).read()
        except IOError as e:
            raise DnsError("acme-dns server {0} is not reachable: {1}".format(provider.url, e))
        return "acme-dns server {0} is reachable".format(provider.url)
    zones = sorted(set(provider.find_zone("_acme-challenge." + n) for n in names)) if not provider.zone else [provider.zone]
    for zone in zones:
        provider.check_key(zone)
    return "{0} answers for zone {1} and accepts TSIG key {2}".format(
        provider.server, ", ".join(zones), provider.key.name.rstrip("."))


def main(argv=None):
    import sys
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] != "check":
        sys.stderr.write("usage: acme_esxi_dns.py check NAME...\n")
        return 2
    try:
        print(check(argv[1:]))
    except (DnsError, socket.error) as e:
        sys.stderr.write("{0}\n".format(redact(str(e))))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
