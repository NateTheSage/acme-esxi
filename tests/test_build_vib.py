"""Unit tests for build/build_vib.py. Run: python3 -m unittest discover -s tests

tests/check-vib.sh additionally checks the output against VMware's vibtools.
"""

import gzip
import hashlib
import io
import os
import re
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(REPO, "build"))
import build_vib as b  # noqa: E402


def ar_members(data):
    assert data[:8] == b"!<arch>\n"
    pos, out = 8, []
    while pos < len(data):
        h = data[pos:pos + 60]
        size = int(h[48:58])
        out.append((h[:16].decode().strip(), data[pos + 60:pos + 60 + size]))
        pos += 60 + size + size % 2
    return out


class VmtarTest(unittest.TestCase):
    def test_round_trip(self):
        entries = [("opt/x/a.sh", b"#!/bin/sh\n", 0o755), ("opt/x/b", b"x" * 1000, 0o644), ("etc/c", b"", 0o644)]
        parsed = b.read_vmtar(b.build_vmtar(entries, 1700000000))
        for path, data, mode in entries:
            self.assertEqual(parsed[path], (mode, data))
        for d in ("opt/", "opt/x/", "etc/"):
            self.assertEqual(parsed[d], (0o755, None))

    def test_header(self):
        h = b.vmtar_header("opt/x", 0o644, 10, 0, b"0", 1536)
        self.assertEqual(len(h), 512)
        self.assertEqual(h[257:265], b"visor  \0")
        self.assertEqual(h[496:500], (1536).to_bytes(4, "little"))
        self.assertRaises(ValueError, b.vmtar_header, "x" * 100, 0o644, 0, 0, b"0", 0)


class BuildTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.vib_id = b.build("1.2.3", 1700000000, cls.tmp)
        with open(os.path.join(cls.tmp, "acme-esxi.vib"), "rb") as f:
            cls.vib = f.read()
        with open(os.path.join(cls.tmp, "acme-esxi-offline-bundle.zip"), "rb") as f:
            cls.bundle = f.read()
        cls.members = dict(ar_members(cls.vib))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_reproducible(self):
        other = tempfile.mkdtemp()
        try:
            b.build("1.2.3", 1700000000, other)
            for name in ("acme-esxi.vib", "acme-esxi-offline-bundle.zip"):
                with open(os.path.join(other, name), "rb") as f:
                    self.assertEqual(hashlib.sha256(f.read()).hexdigest(),
                                     hashlib.sha256(self.vib if name.endswith(".vib") else self.bundle).hexdigest())
        finally:
            shutil.rmtree(other)

    def test_ar_layout(self):
        self.assertEqual([n for n, _ in ar_members(self.vib)], ["descriptor.xml", "sig.pkcs7", "payload1"])
        self.assertEqual(self.members["sig.pkcs7"], b"")

    def test_descriptor(self):
        root = ET.fromstring(self.members["descriptor.xml"])
        self.assertEqual(root.findtext("version"), "1.2.3-0.0.0")
        self.assertEqual(root.findtext("acceptance-level"), "community")
        self.assertEqual(root.findtext("release-date"), "2023-11-14T22:13:20+00:00")
        self.assertEqual(sorted(f.text for f in root.find("file-list")), sorted(p for p, _, _ in b.FILES))
        payload = self.members["payload1"]
        raw = gzip.decompress(payload)
        p = root.find("payloads/payload")
        self.assertEqual((p.get("type"), int(p.get("size"))), ("vgz", len(payload)))
        sums = {(c.get("checksum-type"), c.get("verify-process", "")): c.text for c in p.findall("checksum")}
        self.assertEqual(sums, {("sha-256", ""): hashlib.sha256(payload).hexdigest(),
                                ("sha-256", "gunzip"): hashlib.sha256(raw).hexdigest(),
                                ("sha-1", "gunzip"): hashlib.sha1(raw).hexdigest()})

    def test_payload_is_the_repo_files(self):
        parsed = b.read_vmtar(gzip.decompress(self.members["payload1"]))
        for path, src, mode in b.FILES:
            with open(os.path.join(REPO, src), "rb") as f:
                self.assertEqual(parsed[path], (mode, f.read()), path)

    def test_packages_everything_renew_sh_runs(self):
        with open(os.path.join(REPO, "renew.sh")) as f:
            script = f.read()
        packaged = {os.path.basename(p) for p, _, _ in b.FILES}
        # renew.cfg is the user's; esxi_account.key is only migrated away from an old install.
        for name in set(re.findall(r"\$LOCALDIR/([A-Za-z0-9_.-]+)", script)) - {"renew.cfg", "esxi_account.key"}:
            self.assertIn(name, packaged)
        self.assertIn("renew.sh", packaged)

    def test_offline_bundle(self):
        z = zipfile.ZipFile(io.BytesIO(self.bundle))
        rel = "vib20/acme-esxi/%s.vib" % self.vib_id
        self.assertEqual(sorted(z.namelist()), sorted(["metadata.zip", "vendor-index.xml", "index.xml", rel]))
        self.assertEqual(z.read(rel), self.vib)
        meta = zipfile.ZipFile(io.BytesIO(z.read("metadata.zip")))
        vmware = ET.fromstring(meta.read("vmware.xml"))
        vib_file = vmware.find("bulletin/vibList/vib/vibFile")
        self.assertEqual(vib_file.findtext("relativePath"), rel)
        self.assertEqual(int(vib_file.findtext("packedSize")), len(self.vib))
        self.assertEqual(vib_file.findtext("checksum/checksum"), hashlib.sha256(self.vib).hexdigest())


if __name__ == "__main__":
    unittest.main()
