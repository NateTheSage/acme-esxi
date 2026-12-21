"""Unit tests for acme_esxi_helper.py. Run: python3 -m unittest discover -s tests"""

import os
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import acme_esxi_helper as h  # noqa: E402

DAY = 86400


def make_chain(tmp, days=90):
    """Root -> leaf, like a CA-issued cert (has an authority key identifier)."""
    def run(*args):
        subprocess.check_call(["openssl"] + list(args), cwd=tmp,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt",
        "-subj", "/CN=Unit Test Root", "-days", "3650")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr",
        "-subj", "/CN=esxi.lab.example")
    with open(os.path.join(tmp, "leaf.ext"), "w") as f:
        f.write("subjectAltName=DNS:esxi.lab.example\nauthorityKeyIdentifier=keyid\n")
    run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "leaf.crt", "-days", str(days), "-extfile", "leaf.ext")
    return os.path.join(tmp, "leaf.crt")


class FixedRandom(random.Random):
    def __init__(self, value):
        super().__init__()
        self.value = value

    def random(self):
        return self.value


class CertIdTest(unittest.TestCase):
    def test_rfc9773_example(self):
        # RFC 9773 section 4.1 worked example.
        aki = "69885B6B87464041E1B37B847BA0AE2CDE01C8D4"
        self.assertEqual(h.ari_cert_id(aki, "0087654321"), "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
        # openssl prints the serial without the DER sign byte; it must be re-added.
        self.assertEqual(h.ari_cert_id(aki, "87654321"), "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")

    def test_serial_normalisation(self):
        self.assertTrue(h.ari_cert_id("01", "0A").endswith(".Cg"))   # odd length, no sign byte
        self.assertTrue(h.ari_cert_id("01", "000A").endswith(".Cg"))  # redundant leading zero dropped

    def test_leading_dash_reaches_the_client(self):
        # base64url can start with "-" (AKI byte 0xF8-0xFB). renew.sh must pass it as
        # --replaces=ID; "--replaces ID" made argparse reject it as a missing value.
        cert_id = h.ari_cert_id("F8" + "00" * 19, "01")
        self.assertTrue(cert_id.startswith("-"))
        repo = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        with open(os.path.join(repo, "renew.sh")) as f:
            renew = f.read()
        self.assertIn('--replaces="$certid"', renew)
        out = subprocess.run([sys.executable, os.path.join(repo, "acme_tiny.py"), "--account-key", "/nonexistent",
                              "--csr", "/nonexistent", "--acme-dir", "/nonexistent", "--replaces=" + cert_id],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout
        self.assertNotIn("expected one argument", out)


class TimeParsingTest(unittest.TestCase):
    def test_rfc3339(self):
        self.assertEqual(h.parse_rfc3339("1970-01-02T00:00:00Z"), DAY)
        self.assertEqual(h.parse_rfc3339("1970-01-02T01:00:00+01:00"), DAY)
        self.assertEqual(h.parse_rfc3339("1970-01-01T23:00:00-01:00"), DAY)
        self.assertAlmostEqual(h.parse_rfc3339("1970-01-02T00:00:00.5Z"), DAY + 0.5)
        with self.assertRaises(ValueError):
            h.parse_rfc3339("yesterday")

    def test_openssl_time(self):
        self.assertEqual(h.parse_openssl_time("Jan  2 00:00:00 1970 GMT"), DAY)
        self.assertEqual(h.parse_openssl_time("Jan 12 00:00:00 1970 GMT"), 11 * DAY)


class DecideTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cert = make_chain(cls.tmp, days=90)
        cls.info = h.cert_info(cls.cert)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def fetch_with_window(self, start, end, seen=None):
        def fetch(url):
            if seen is not None:
                seen.append(url)
            if url == "https://ca/dir":
                return {"newOrder": "x", "renewalInfo": "https://ca/renewal-info"}
            return {"suggestedWindow": {"start": start, "end": end}}
        return fetch

    def no_ari(self, url):
        return {"newOrder": "x"}

    def failing_fetch(self, url):
        raise IOError("connection refused")

    def test_cert_info(self):
        self.assertIsNotNone(self.info["aki"])
        self.assertAlmostEqual(self.info["not_after"] - self.info["not_before"], 90 * DAY, delta=5)

    def test_ari_inside_window_renews(self):
        seen = []
        fetch = self.fetch_with_window("2000-01-01T00:00:00Z", "2000-01-02T00:00:00Z", seen)
        action, reason = h.decide(self.cert, "https://ca/dir", fetch=fetch)
        self.assertEqual(action, "renew")
        self.assertIn("ARI", reason)
        # CertID path appended to the renewalInfo URL
        self.assertTrue(seen[1].startswith("https://ca/renewal-info/"))
        self.assertEqual(seen[1].split("/")[-1], h.ari_cert_id(self.info["aki"], self.info["serial"]))

    def test_ari_future_window_waits(self):
        fetch = self.fetch_with_window("2999-01-01T00:00:00Z", "2999-01-02T00:00:00Z")
        action, reason = h.decide(self.cert, "https://ca/dir", fetch=fetch)
        self.assertEqual(action, "wait")
        self.assertIn("ARI", reason)

    def test_ari_random_point_in_window(self):
        start, end = 1000 * DAY, 1002 * DAY
        fetch = self.fetch_with_window(h.time.strftime("%Y-%m-%dT%H:%M:%SZ", h.time.gmtime(start)),
                                       h.time.strftime("%Y-%m-%dT%H:%M:%SZ", h.time.gmtime(end)))
        # Pebble/LE style: random time in window; before it -> wait, after it -> renew
        self.assertEqual(h.decide(self.cert, "https://ca/dir", now=start + DAY - 1, fetch=fetch,
                                  rng=FixedRandom(0.5))[0], "wait")
        self.assertEqual(h.decide(self.cert, "https://ca/dir", now=start + DAY + 1, fetch=fetch,
                                  rng=FixedRandom(0.5))[0], "renew")

    def test_fallback_without_ari(self):
        nb, na = self.info["not_before"], self.info["not_after"]
        third = (na - nb) / 3.0
        action, reason = h.decide(self.cert, "https://ca/dir", now=na - third - 60, fetch=self.no_ari)
        self.assertEqual(action, "wait")
        self.assertIn("ARI unavailable", reason)
        action, _ = h.decide(self.cert, "https://ca/dir", now=na - third + 60, fetch=self.no_ari)
        self.assertEqual(action, "renew")

    def test_fallback_when_ca_unreachable(self):
        action, reason = h.decide(self.cert, "https://ca/dir", fetch=self.failing_fetch)
        self.assertEqual(action, "wait")
        self.assertIn("connection refused", reason)

    def test_renew_days_overrides_ari(self):
        fetch = self.fetch_with_window("2000-01-01T00:00:00Z", "2000-01-02T00:00:00Z")
        self.assertEqual(h.decide(self.cert, "https://ca/dir", renew_days=10, fetch=fetch)[0], "wait")
        self.assertEqual(h.decide(self.cert, "https://ca/dir", renew_days=100, fetch=fetch)[0], "renew")

    def test_expired_always_renews(self):
        action, reason = h.decide(self.cert, "https://ca/dir", now=self.info["not_after"] + 1,
                                  fetch=self.failing_fetch)
        self.assertEqual(action, "renew")
        self.assertIn("expired", reason)

    def test_check_directory(self):
        self.assertEqual(h.check_directory("https://ca/dir", fetch=self.no_ari), "ok")
        with self.assertRaises(ValueError):
            h.check_directory("https://ca/dir", fetch=lambda url: {"hello": "world"})


class ChallengeServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.www = os.path.join(self.tmp, "www")
        os.mkdir(self.www)
        with open(os.path.join(self.www, "tok_en-1"), "w") as f:
            f.write("tok_en-1.thumbprint")
        with open(os.path.join(self.tmp, "account.key"), "w") as f:
            f.write("SECRET KEY")
        self.servers = h.challenge_servers(self.www, 0)
        for srv in self.servers:
            t = threading.Thread(target=srv.serve_forever)
            t.daemon = True
            t.start()
        self.port = self.servers[0].server_address[1]

    def tearDown(self):
        for srv in self.servers:
            srv.shutdown()
            srv.server_close()
        shutil.rmtree(self.tmp)

    def request(self, method, path):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body

    def test_loopback_only(self):
        self.assertEqual(self.servers[0].server_address[0], "127.0.0.1")
        for srv in self.servers[1:]:
            self.assertEqual(srv.server_address[0], "::1")

    def test_serves_token(self):
        self.assertEqual(self.request("GET", "/.well-known/acme-challenge/tok_en-1"), (200, b"tok_en-1.thumbprint"))
        self.assertEqual(self.request("HEAD", "/.well-known/acme-challenge/tok_en-1"), (200, b""))

    def test_nothing_else(self):
        for path in ("/.well-known/acme-challenge/../account.key", "/.well-known/acme-challenge/%2e%2e/account.key",
                     "/account.key", "/www/tok_en-1", "/", "/.well-known/acme-challenge/",
                     "/.well-known/acme-challenge/missing", "/.well-known/acme-challenge/tok_en-1?x=1"):
            status, body = self.request("GET", path)
            self.assertEqual(status, 404, path)
            self.assertNotIn(b"SECRET", body)

    def test_get_only(self):
        for method in ("POST", "PUT", "DELETE", "OPTIONS"):
            self.assertEqual(self.request(method, "/.well-known/acme-challenge/tok_en-1")[0], 405, method)


class HttpsOnlyTest(unittest.TestCase):
    def test_fetch_json_refuses_http(self):
        self.assertRaisesRegex(ValueError, "only https", h.fetch_json, "http://ca.example/directory")


if __name__ == "__main__":
    unittest.main()
