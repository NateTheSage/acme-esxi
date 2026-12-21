#!/usr/bin/env python
#
# Helper for renew.sh. Released under the GNU GPLv3 License.
#
# Uses only the Python standard library and the openssl binary, and stays
# compatible with Python 3.5+, so it runs on the Python that ships with ESXi.
#
#   decide    --cert FILE --directory-url URL [--renew-days N]
#             Print "renew<TAB>reason" or "wait<TAB>reason".
#   directory --directory-url URL
#             Check that the ACME directory is reachable and valid.
#   certid    --cert FILE
#             Print the certificate's ARI CertID (for "replaces" in new orders).
#   serve     --dir DIR --port N
#             HTTP-01 challenge server on 127.0.0.1 and ::1 only. Answers GET and
#             HEAD for /.well-known/acme-challenge/<token> with files from DIR,
#             and nothing else.
"""Renewal decisions (ACME Renewal Information, RFC 9773) for acme-esxi."""

import argparse
import base64
import binascii
import calendar
import json
import os
import random
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.request import Request, urlopen

USER_AGENT = "acme-esxi"
HTTP_TIMEOUT = 30


def _openssl_x509(cert, *args):
    cmd = ["openssl", "x509", "-noout", "-in", cert] + list(args)
    return subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode("utf8")


def parse_openssl_time(value):
    """Parse openssl's 'Mar  1 04:12:19 2027 GMT' format to a Unix timestamp."""
    return calendar.timegm(time.strptime(value.strip(), "%b %d %H:%M:%S %Y GMT"))


_RFC3339 = re.compile(
    r"^(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d):(\d\d)(\.\d+)?([Zz]|[+-]\d\d:\d\d)$")


def parse_rfc3339(value):
    """Parse an RFC 3339 timestamp (as used by ARI) to a Unix timestamp."""
    m = _RFC3339.match(value.strip())
    if not m:
        raise ValueError("not an RFC 3339 timestamp: {0!r}".format(value))
    year, month, day, hour, minute, second = (int(x) for x in m.group(1, 2, 3, 4, 5, 6))
    ts = calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))
    if m.group(7):
        ts += float(m.group(7))
    tz = m.group(8)
    if tz not in ("Z", "z"):
        offset = int(tz[1:3]) * 3600 + int(tz[4:6]) * 60
        ts -= offset if tz[0] == "+" else -offset
    return ts


def format_ts(ts):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


def cert_info(cert):
    """Return validity, serial and authority key identifier of a PEM cert."""
    fields = {}
    for line in _openssl_x509(cert, "-startdate", "-enddate", "-serial").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    text = _openssl_x509(cert, "-text")
    # OpenSSL 1.x prints "keyid:AB:CD:..", 3.x prints "AB:CD:..".
    m = re.search(r"Authority Key Identifier:\s*(?:keyid:)?([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})+)", text)
    return {
        "not_before": parse_openssl_time(fields["notBefore"]),
        "not_after": parse_openssl_time(fields["notAfter"]),
        "serial": fields["serial"],
        "aki": m.group(1).replace(":", "") if m else None,
    }


def _b64url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def ari_cert_id(aki_hex, serial_hex):
    """Build the RFC 9773 CertID: base64url(AKI keyIdentifier).base64url(serial DER value)."""
    if len(serial_hex) % 2:
        serial_hex = "0" + serial_hex
    serial = binascii.unhexlify(serial_hex).lstrip(b"\x00") or b"\x00"
    if serial[0] & 0x80:
        serial = b"\x00" + serial  # DER INTEGER sign byte
    return _b64url(binascii.unhexlify(aki_hex)) + "." + _b64url(serial)


def tls_context():
    """Verify servers against SSL_CERT_FILE only (if set), with TLS 1.2 or later."""
    ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)
    if hasattr(ssl, "TLSVersion"):  # Python 3.7+
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # novermin (guarded by hasattr)
    else:
        ctx.options |= ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    return ctx


def fetch_json(url):
    if not url.startswith("https://"):
        raise ValueError("refusing to use {0}: only https:// URLs are allowed".format(url))
    req = Request(url, headers={"User-Agent": USER_AGENT})
    resp = urlopen(req, timeout=HTTP_TIMEOUT, context=tls_context())
    return json.loads(resp.read().decode("utf8"))


def ari_window(info, directory_url, fetch=fetch_json):
    """Return (start, end) from the CA's renewalInfo, or raise if unavailable."""
    if not info["aki"]:
        raise ValueError("certificate has no authority key identifier")
    directory = fetch(directory_url)
    base = directory.get("renewalInfo")
    if not base:
        raise ValueError("CA does not offer renewalInfo")
    url = base.rstrip("/") + "/" + ari_cert_id(info["aki"], info["serial"])
    window = fetch(url)["suggestedWindow"]
    start, end = parse_rfc3339(window["start"]), parse_rfc3339(window["end"])
    if end < start:
        raise ValueError("invalid suggestedWindow (end before start)")
    return start, end


def decide(cert, directory_url, renew_days=None, now=None, fetch=fetch_json, rng=random):
    """Return ("renew"|"wait", reason)."""
    info = cert_info(cert)
    now = time.time() if now is None else now

    if now >= info["not_after"]:
        return "renew", "certificate expired on {0}".format(format_ts(info["not_after"]))

    if renew_days is not None:
        if info["not_after"] - now < renew_days * 86400:
            return "renew", "expires {0}, within RENEW_DAYS={1}".format(format_ts(info["not_after"]), renew_days)
        return "wait", "expires {0}, more than RENEW_DAYS={1} days away".format(format_ts(info["not_after"]), renew_days)

    try:
        start, end = ari_window(info, directory_url, fetch)
    except Exception as e:  # any ARI problem falls back to the lifetime rule
        ari_note = "ARI unavailable ({0}); ".format(e)
    else:
        # RFC 9773 section 4.2: pick a uniformly random time inside the window.
        chosen = start + rng.random() * (end - start)
        if now >= chosen:
            return "renew", "inside the CA's suggested renewal window {0} - {1} (ARI)".format(format_ts(start), format_ts(end))
        return "wait", "CA suggests renewing between {0} and {1} (ARI)".format(format_ts(start), format_ts(end))

    due = info["not_after"] - (info["not_after"] - info["not_before"]) / 3.0
    if now >= due:
        return "renew", ari_note + "less than a third of the certificate's lifetime left"
    return "wait", ari_note + "renewal due from {0} (one third of lifetime left)".format(format_ts(due))


def check_directory(directory_url, fetch=fetch_json):
    directory = fetch(directory_url)
    if "newOrder" not in directory:
        raise ValueError("response is not an ACME directory")
    return "ok"


CHALLENGE_PATH = re.compile(r"^/\.well-known/acme-challenge/([A-Za-z0-9_-]{1,256})$")


def challenge_handler(directory):
    """Request handler serving only challenge tokens from directory."""
    class Handler(BaseHTTPRequestHandler):
        server_version = "acme-esxi"
        sys_version = ""

        def _reply(self, code, body=b"", content_type="text/plain"):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            match = CHALLENGE_PATH.match(self.path)
            token = match.group(1) if match else None
            # Serve only a file that is already in the directory, opened by its
            # listed name, so the request never builds a path of its own.
            try:
                names = [n for n in os.listdir(directory) if n == token] if token else []
            except OSError:  # directory removed under us
                names = []
            path = os.path.join(directory, names[0]) if names else None
            if path and os.path.isfile(path):
                with open(path, "rb") as f:
                    self._reply(200, f.read(), "application/octet-stream")
            else:
                self._reply(404, b"not found\n")

        do_HEAD = do_GET

        def _not_allowed(self):
            self._reply(405, b"method not allowed\n")

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed

        def log_message(self, *args):
            pass

    return Handler


class _HTTPServer6(HTTPServer):
    address_family = socket.AF_INET6


def challenge_servers(directory, port):
    """Bind on 127.0.0.1, and on ::1 where the host has IPv6. Never on other addresses."""
    handler = challenge_handler(directory)
    servers = [HTTPServer(("127.0.0.1", port), handler)]
    try:
        servers.append(_HTTPServer6(("::1", port), handler))
    except (OSError, socket.error):
        pass  # no IPv6 on this host; the IPv4 listener is enough for rhttpproxy
    return servers


def serve(directory, port):
    servers = challenge_servers(directory, port)
    for srv in servers[1:]:
        t = threading.Thread(target=srv.serve_forever)
        t.daemon = True
        t.start()
    servers[0].serve_forever()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    p_decide = sub.add_parser("decide")
    p_decide.add_argument("--cert", required=True)
    p_decide.add_argument("--directory-url", required=True)
    p_decide.add_argument("--renew-days", type=int, default=None)
    p_dir = sub.add_parser("directory")
    p_dir.add_argument("--directory-url", required=True)
    p_certid = sub.add_parser("certid")
    p_certid.add_argument("--cert", required=True)
    p_serve = sub.add_parser("serve")
    p_serve.add_argument("--dir", required=True)
    p_serve.add_argument("--port", type=int, required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "decide":
            action, reason = decide(args.cert, args.directory_url, args.renew_days)
            print("{0}\t{1}".format(action, reason))
        elif args.command == "directory":
            print(check_directory(args.directory_url))
        elif args.command == "certid":
            info = cert_info(args.cert)
            if not info["aki"]:
                raise ValueError("certificate has no authority key identifier")
            print(ari_cert_id(info["aki"], info["serial"]))
        elif args.command == "serve":
            serve(args.dir, args.port)
        else:
            parser.print_help()
            return 2
    except Exception as e:
        sys.stderr.write("acme_esxi_helper: {0}\n".format(e))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
