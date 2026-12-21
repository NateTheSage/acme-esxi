"""Unit tests for acme_esxi_dns.py. Run: python3 -m unittest discover -s tests

Interoperability with a real server (BIND) is covered by tests/e2e-pebble.sh;
these check the wire format, TSIG verification and provider settings.
"""

import base64
import hmac
import os
import shutil
import stat
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import acme_esxi_dns as d  # noqa: E402

SECRET = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()


def server_sign(key, response, request_mac, time_signed, error=0):
    """Sign a response the way a server does (RFC 8945 5.3): MAC over request MAC + response."""
    mac = hmac.new(key.secret, struct.pack("!H", len(request_mac)) + request_mac + response
                   + key._variables(time_signed, d.TSIG_FUDGE, error), key.digest).digest()
    msg_id = struct.unpack("!H", response[:2])[0]
    rdata = (d.encode_name(key.algorithm)
             + struct.pack("!HIH", time_signed >> 32, time_signed & 0xFFFFFFFF, d.TSIG_FUDGE)
             + struct.pack("!H", len(mac)) + mac + struct.pack("!HHH", msg_id, error, 0))
    rr = d.encode_name(key.name) + struct.pack("!HHIH", d.TYPE_TSIG, d.CLASS_ANY, 0, len(rdata)) + rdata
    arcount = struct.unpack("!H", response[10:12])[0]
    return response[:10] + struct.pack("!H", arcount + 1) + response[12:] + rr


def as_response(query):
    """The query echoed back with QR set, as a minimal server answer."""
    flags = struct.unpack("!H", query[2:4])[0] | 0x8000
    return query[:2] + struct.pack("!H", flags) + query[4:]


class WireFormatTest(unittest.TestCase):
    def test_name_round_trip(self):
        wire = d.encode_name("_acme-challenge.esxi.lab.example")
        self.assertEqual(wire, b"\x0f_acme-challenge\x04esxi\x03lab\x07example\x00")
        self.assertEqual(d.decode_name(wire, 0), ("_acme-challenge.esxi.lab.example.", len(wire)))

    def test_compression_pointer(self):
        msg = b"\x00" * 12 + d.encode_name("lab.example") + b"\x04esxi\xc0\x0c"
        start = 12 + len(d.encode_name("lab.example"))
        self.assertEqual(d.decode_name(msg, start), ("esxi.lab.example.", len(msg)))

    def test_txt_rdata(self):
        value = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0"  # ACME values are 43 characters
        self.assertEqual(d.txt_rdata(value), b"\x2b" + value.encode())
        self.assertRaises(d.DnsError, d.txt_rdata, "x" * 256)

    def test_update_message(self):
        msg = d.build_update("lab.example.", [("_acme-challenge.esxi.lab.example", d.CLASS_IN, 60, d.txt_rdata("v"))])
        parsed = d.parse_message(msg)
        flags = struct.unpack("!H", msg[2:4])[0]
        self.assertEqual((flags >> 11) & 0xF, d.OPCODE_UPDATE)
        self.assertEqual(parsed["counts"], (1, 0, 1, 0))  # zone, prerequisites, update, additional


class TsigTest(unittest.TestCase):
    def setUp(self):
        self.key = d.TsigKey("acme-key", SECRET)
        self.query, self.mac = self.key.sign(d.build_query("lab.example", d.TYPE_SOA), time_signed=1700000000)

    def test_sign_adds_one_tsig_record(self):
        parsed = d.parse_message(self.query)
        self.assertEqual(parsed["counts"][3], 1)
        self.assertEqual(parsed["additional"][0]["type"], d.TYPE_TSIG)
        self.assertEqual(len(self.mac), 32)

    def test_valid_response_verifies(self):
        self.key.verify(server_sign(self.key, as_response(d.build_query("lab.example", d.TYPE_SOA)),
                                    self.mac, 1700000001), self.mac)

    def test_tampered_response_fails(self):
        resp = bytearray(server_sign(self.key, as_response(d.build_query("lab.example", d.TYPE_SOA)),
                                     self.mac, 1700000001))
        resp[3] ^= 0x01
        self.assertRaisesRegex(d.DnsError, "does not verify", self.key.verify, bytes(resp), self.mac)

    def test_wrong_key_fails(self):
        other = d.TsigKey("acme-key", base64.b64encode(b"another secret").decode())
        resp = server_sign(other, as_response(d.build_query("lab.example", d.TYPE_SOA)), self.mac, 1700000001)
        self.assertRaisesRegex(d.DnsError, "does not verify", self.key.verify, resp, self.mac)

    def test_server_error_reported(self):
        resp = server_sign(self.key, as_response(d.build_query("lab.example", d.TYPE_SOA)), self.mac, 1700000001,
                           error=16)
        self.assertRaisesRegex(d.DnsError, "BADSIG", self.key.verify, resp, self.mac)

    def test_unsigned_response_fails(self):
        resp = as_response(d.build_query("lab.example", d.TYPE_SOA))
        self.assertRaisesRegex(d.DnsError, "not TSIG-signed", self.key.verify, resp, self.mac)

    def test_algorithms(self):
        for alg, size in (("hmac-sha256", 32), ("hmac-sha384", 48), ("hmac-sha512", 64)):
            _, mac = d.TsigKey("k", SECRET, alg).sign(d.build_query("lab.example", d.TYPE_SOA))
            self.assertEqual(len(mac), size)
        self.assertRaises(d.DnsError, d.TsigKey, "k", SECRET, "hmac-md5")


class ProviderSettingsTest(unittest.TestCase):
    def test_unknown_provider(self):
        self.assertRaisesRegex(d.DnsError, "DNS_PROVIDER must be", d.provider_from_env, {"DNS_PROVIDER": "x"})

    def test_rfc2136_needs_key(self):
        env = {"DNS_PROVIDER": "rfc2136", "RFC2136_SERVER": "127.0.0.1", "RFC2136_TSIG_NAME": "k"}
        self.assertRaisesRegex(d.DnsError, "RFC2136_TSIG_SECRET", d.provider_from_env, env)

    def test_rfc2136_settings(self):
        p = d.provider_from_env({"DNS_PROVIDER": "rfc2136", "RFC2136_SERVER": "192.0.2.53", "RFC2136_PORT": "5353",
                                 "RFC2136_PROTOCOL": "tcp", "RFC2136_ZONE": "lab.example",
                                 "RFC2136_TSIG_NAME": "k", "RFC2136_TSIG_SECRET": SECRET})
        self.assertEqual((p.server, p.port, p.protocol, p.zone), ("192.0.2.53", 5353, "tcp", "lab.example."))
        self.assertEqual(p.find_zone("_acme-challenge.esxi.lab.example"), "lab.example.")

    def test_acme_dns_missing_settings(self):
        self.assertRaisesRegex(d.DnsError, "ACMEDNS_PASSWORD", d.provider_from_env,
                               {"DNS_PROVIDER": "acme-dns", "ACMEDNS_URL": "https://a", "ACMEDNS_USERNAME": "u",
                                "ACMEDNS_SUBDOMAIN": "s"})

    def test_acme_dns_name_limit(self):
        env = {"DNS_PROVIDER": "acme-dns", "ACMEDNS_URL": "https://a", "ACMEDNS_USERNAME": "u",
               "ACMEDNS_PASSWORD": "p", "ACMEDNS_SUBDOMAIN": "s"}
        self.assertRaisesRegex(d.DnsError, "at most two", d.check, ["a.example", "b.example", "c.example"], env)


class HookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def hook(self, rc):
        path = os.path.join(self.tmp, "hook.sh")
        with open(path, "w") as f:
            f.write('#!/bin/sh\necho "$@" >> "{0}/calls"\nexit {1}\n'.format(self.tmp, rc))
        os.chmod(path, stat.S_IRWXU)
        return path

    def test_add_and_del(self):
        p = d.HookProvider(self.hook(0))
        p.add("_acme-challenge.esxi.lab.example", "tok")
        p.remove("_acme-challenge.esxi.lab.example", "tok")
        with open(os.path.join(self.tmp, "calls")) as f:
            self.assertEqual(f.read(), "add _acme-challenge.esxi.lab.example tok\n"
                                       "del _acme-challenge.esxi.lab.example tok\n")

    def test_failure(self):
        self.assertRaisesRegex(d.DnsError, "exit code 3", d.HookProvider(self.hook(3)).add, "x.example", "tok")

    def test_check_needs_executable(self):
        path = os.path.join(self.tmp, "nope.sh")
        open(path, "w").close()
        self.assertRaisesRegex(d.DnsError, "not an executable", d.check, ["x.example"],
                               {"DNS_PROVIDER": "hook", "DNS_HOOK": path})


if __name__ == "__main__":
    unittest.main()
