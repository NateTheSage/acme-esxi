#!/usr/bin/env python3
"""Build the acme-esxi VIB and offline bundle without VMware's vibauthor.

Standard library only; runs on any Linux (or macOS) with Python 3.6+.

    build/build_vib.py [--version X.Y.Z] [--out DIR]

The version defaults to the latest X.Y.Z git tag (else 0.0.1), and every
timestamp comes from SOURCE_DATE_EPOCH (default: the last commit's time), so
the same commit always gives byte-identical files.

Layout, matching what vibauthor produces (checked by tests/check-vib.sh against
VMware's own vibtools):
  - the VIB is an ar archive: descriptor.xml, sig.pkcs7 (empty: unsigned), payload1
  - payload1 is a "vgz": gzip of a vmtar ("visor" tar) stream, i.e. all tar
    headers first, then an empty block, then the file contents; each header
    holds its file's absolute offset as a little-endian uint32 at byte 496
  - descriptor.xml lists every file and the payload's sha-256 (as stored), plus
    sha-256 and sha-1 of the uncompressed payload; ESXi 8 requires the sha-256
    one ("verify-process" gunzip), which vibauthor does not write
  - the offline bundle is a depot zip: index.xml, vendor-index.xml,
    metadata.zip and vib20/<name>/<vib id>.vib
"""

import argparse
import gzip
import hashlib
import io
import os
import re
import struct
import subprocess
import sys
import time
import zipfile
from xml.sax.saxutils import escape

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "acme-esxi"
VENDOR = "natethesage"
SUMMARY = "ACME and Let's Encrypt for ESXi"
URL = "https://github.com/NateTheSage/acme-esxi"
ACCEPTANCE = "community"
PLATFORM = '<softwarePlatform locale="" version="5.*" productLineID="embeddedEsx"/>'

# (path in the payload, source file in the repo, mode)
FILES = [
    ("etc/init.d/acme-esxi", "acme-esxi", 0o755),
    ("opt/acme-esxi/acme_esxi_dns.py", "acme_esxi_dns.py", 0o644),
    ("opt/acme-esxi/acme_esxi_helper.py", "acme_esxi_helper.py", 0o644),
    ("opt/acme-esxi/acme_tiny.py", "acme_tiny.py", 0o644),
    ("opt/acme-esxi/ca-certificates.crt", "ca-certificates.crt", 0o644),
    ("opt/acme-esxi/renew.cfg.example", "renew.cfg.example", 0o644),
    ("opt/acme-esxi/renew.sh", "renew.sh", 0o755),
]

BLOCK = 512


# --- vmtar ---------------------------------------------------------------------

def _octal(value, width):
    return ("%0*o" % (width - 1, value)).encode("ascii") + b"\0"


def vmtar_header(name, mode, size, mtime, typeflag, offset):
    if len(name) > 99:
        raise ValueError("path too long for vmtar: " + name)
    h = bytearray(BLOCK)
    h[0:len(name)] = name.encode("ascii")
    h[100:108] = _octal(mode, 8)
    h[108:116] = _octal(0, 8)          # uid
    h[116:124] = _octal(0, 8)          # gid
    h[124:136] = _octal(size, 12)
    h[136:148] = _octal(mtime, 12)
    h[148:156] = b" " * 8              # checksum placeholder
    h[156:157] = typeflag
    h[257:265] = b"visor  \0"
    h[265:269] = b"root"
    h[297:301] = b"root"
    struct.pack_into("<I", h, 496, offset)
    h[148:156] = ("%06o" % sum(h)).encode("ascii") + b"\0 "
    return bytes(h)


def build_vmtar(entries, mtime):
    """entries: [(path, data, mode)]. Returns the uncompressed vmtar stream."""
    dirs = set()
    for path, _, _ in entries:
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]) + "/")
    items = sorted([(d, None, 0o755) for d in dirs] + list(entries), key=lambda e: e[0])
    data_start = (len(items) + 1) * BLOCK  # all headers, then one zero block
    headers, blobs, offset = [], [], data_start
    files = [e for e in items if e[1] is not None]
    for path, data, mode in items:
        if data is None:
            headers.append(vmtar_header(path, mode, 0, mtime, b"5", 0))
            continue
        headers.append(vmtar_header(path, mode, len(data), mtime, b"0", offset))
        last = path == files[-1][0]
        padded = data if last else data + b"\0" * (-len(data) % BLOCK)
        blobs.append(padded)
        offset += len(padded)
    return b"".join(headers) + b"\0" * BLOCK + b"".join(blobs)


def read_vmtar(stream):
    """Parse a vmtar stream into {path: (mode, data or None)}; used by the tests."""
    out, pos = {}, 0
    while pos + BLOCK <= len(stream) and stream[pos] != 0:
        h = stream[pos:pos + BLOCK]
        if h[257:262] != b"visor":
            raise ValueError("not a vmtar header at %d" % pos)
        stored = int(h[148:154], 8)
        if stored != sum(h[:148]) + 8 * 32 + sum(h[156:]):
            raise ValueError("bad header checksum at %d" % pos)
        name = h[0:100].rstrip(b"\0").decode("ascii")
        mode, size = int(h[100:107], 8), int(h[124:135], 8)
        offset = struct.unpack_from("<I", h, 496)[0]
        out[name] = (mode, stream[offset:offset + size] if h[156:157] == b"0" else None)
        pos += BLOCK
    return out


# --- VIB -------------------------------------------------------------------------

def gzip_bytes(data, mtime, filename):
    buf = io.BytesIO()
    with gzip.GzipFile(filename=filename, mode="wb", compresslevel=9, fileobj=buf, mtime=mtime) as f:
        f.write(data)
    return buf.getvalue()


def ar_archive(members):
    out = [b"!<arch>\n"]
    for name, data in members:
        out.append(("%-16s%-12s%-6s%-6s%-8s%-10s`\n" % (name, 0, 0, 0, 0, len(data))).encode("ascii"))
        out.append(data + (b"\n" if len(data) % 2 else b""))
    return b"".join(out)


def vib_descriptor(version, release_date, payload, raw, files, extra=""):
    file_list = "".join("<file>%s</file>" % escape(p) for p in sorted(files))
    return (
        '<vib version="5.0"><type>bootbank</type><name>%(name)s</name><version>%(version)s</version>'
        '<vendor>%(vendor)s</vendor><summary>%(summary)s</summary><description>%(summary)s</description>'
        '<release-date>%(date)s</release-date><urls><url key="%(name)s">%(url)s</url></urls>'
        '<relationships><depends/><conflicts/><replaces/><provides/><compatibleWith/></relationships>'
        '<software-tags/>%(extra)s<system-requires><maintenance-mode>false</maintenance-mode></system-requires>'
        '<file-list>%(files)s</file-list><acceptance-level>%(acceptance)s</acceptance-level>'
        '<live-install-allowed>true</live-install-allowed><live-remove-allowed>true</live-remove-allowed>'
        '<cimom-restart>false</cimom-restart><stateless-ready>true</stateless-ready><overlay>false</overlay>'
        '<payloads><payload name="payload1" type="vgz" size="%(size)d">'
        '<checksum checksum-type="sha-256">%(sha256)s</checksum>'
        '<checksum checksum-type="sha-256" verify-process="gunzip">%(sha256raw)s</checksum>'
        '<checksum checksum-type="sha-1" verify-process="gunzip">%(sha1raw)s</checksum>'
        '</payload></payloads></vib>'
    ) % {
        "name": NAME, "version": escape(version), "vendor": VENDOR, "summary": escape(SUMMARY),
        "date": release_date, "url": escape(URL), "extra": extra, "files": file_list,
        "acceptance": ACCEPTANCE, "size": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "sha256raw": hashlib.sha256(raw).hexdigest(),
        "sha1raw": hashlib.sha1(raw).hexdigest(),
    }


# --- Offline bundle ------------------------------------------------------------------

def zip_bytes(members, mtime):
    date_time = time.gmtime(max(mtime, 315532800))[:6]  # zip can't store dates before 1980
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            info = zipfile.ZipInfo(name, date_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return buf.getvalue()


def offline_bundle(vib_id, vib, version, release_date, descriptor_inner, mtime):
    rel = "vib20/%s/%s.vib" % (NAME, vib_id)
    sha = hashlib.sha256(vib).hexdigest()
    vendor_index = ("<metaList>\n  <metadata>\n    <productId>embeddedEsx</productId>\n    <version>5.*</version>\n"
                    "    <locale></locale>\n    <url>metadata.zip</url>\n    <channelName>default</channelName>\n"
                    "  </metadata>\n</metaList>\n")
    index = ("<vendorList>\n  <vendor>\n    <name>%s</name>\n    <code>Unknown</code>\n"
             "    <indexfile>vendor-index.xml</indexfile>\n    <patchUrl></patchUrl>\n    <relativePath></relativePath>\n"
             "    <content>\n      <name>VMware ESX</name>\n      <type>http://www.vmware.com/depotmanagement/esx</type>\n"
             "    </content>\n  </vendor>\n</vendorList>\n") % VENDOR
    bulletin_fields = (
        "<id>%(name)s</id><vendor>%(vendor)s</vendor><summary>%(summary)s</summary><severity>general</severity>"
        "<category>general</category><urgency>important</urgency><releaseType>extension</releaseType>"
        "<description>%(summary)s</description><kbUrl>%(url)s</kbUrl><contact>%(url)s</contact>"
        "<releaseDate>%(date)s</releaseDate><platforms>%(platform)s</platforms>"
    ) % {"name": NAME, "vendor": VENDOR, "summary": escape(SUMMARY), "url": escape(URL),
         "date": release_date, "platform": PLATFORM}
    bulletin = "<bulletin>%s<vibList><vibID>%s</vibID></vibList></bulletin>" % (bulletin_fields, vib_id)
    vmware_xml = (
        "<metadataResponse><version>3.0</version><timestamp>%(date)s</timestamp><bulletin>%(fields)s<vibList><vib>"
        "<vibVersion>1.4.5</vibVersion><vibID>%(id)s</vibID><name>%(name)s</name><version>%(version)s</version>"
        "<vendor>%(vendor)s</vendor><vibType>bootbank</vibType><summary>%(summary)s</summary>"
        "<systemReqs><maintenanceMode>false</maintenanceMode>"
        '<swPlatform locale="" version="5.*" productLineID="embeddedEsx"/></systemReqs>'
        "<relationships><depends/><conflicts/><replaces/><provides/><compatibleWith/></relationships>"
        "<postInstall><rebootRequired>false</rebootRequired><hostdRestart>false</hostdRestart></postInstall>"
        "<vibFile><sourceUrl></sourceUrl><relativePath>%(rel)s</relativePath><packedSize>%(size)d</packedSize>"
        "<checksum><checksumType>sha-256</checksumType><checksum>%(sha)s</checksum></checksum></vibFile>"
        "</vib></vibList></bulletin></metadataResponse>\n"
    ) % {"date": release_date, "fields": bulletin_fields, "id": vib_id, "name": NAME, "version": escape(version),
         "vendor": VENDOR, "summary": escape(SUMMARY), "rel": rel, "size": len(vib), "sha": sha}
    metadata = zip_bytes([
        ("vmware.xml", vmware_xml.encode("utf8")),
        ("vendor-index.xml", vendor_index.encode("utf8")),
        ("vibs/%s.xml" % vib_id, descriptor_inner.encode("utf8")),
        ("bulletins/%s.xml" % NAME, bulletin.encode("utf8")),
    ], mtime)
    return zip_bytes([
        ("metadata.zip", metadata),
        ("vendor-index.xml", vendor_index.encode("utf8")),
        ("index.xml", index.encode("utf8")),
        (rel, vib),
    ], mtime)


# --- main ----------------------------------------------------------------------------

def git(*args):
    return subprocess.check_output(["git", "-C", REPO] + list(args), stderr=subprocess.DEVNULL).decode().strip()


def default_version():
    try:
        return git("describe", "--tags", "--abbrev=0", "--match", "v[0-9]*.[0-9]*.[0-9]*")[1:]
    except (subprocess.CalledProcessError, OSError):
        return "0.0.1"


def default_epoch():
    if os.environ.get("SOURCE_DATE_EPOCH"):
        return int(os.environ["SOURCE_DATE_EPOCH"])
    try:
        return int(git("log", "-1", "--format=%ct"))
    except (subprocess.CalledProcessError, OSError, ValueError):
        return 0


def build(version, epoch, out_dir):
    full_version = version + "-0.0.0"
    release_date = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(epoch))
    entries = []
    for path, src, mode in FILES:
        with open(os.path.join(REPO, src), "rb") as f:
            entries.append((path, f.read(), mode))
    raw = build_vmtar(entries, epoch)
    payload = gzip_bytes(raw, epoch, "payload1.tar.vtar")
    files = [p for p, _, _ in FILES]
    descriptor = vib_descriptor(full_version, release_date, payload, raw, files)
    vib = ar_archive([("descriptor.xml", descriptor.encode("utf8")), ("sig.pkcs7", b""), ("payload1", payload)])
    vib_id = "%s_bootbank_%s_%s" % (VENDOR, NAME, full_version)
    inner = vib_descriptor(full_version, release_date, payload, raw, files, extra=(
        "<relative-path>vib20/%s/%s.vib</relative-path><packed-size>%d</packed-size>"
        '<checksum checksum-type="sha-256">%s</checksum>') % (NAME, vib_id, len(vib), hashlib.sha256(vib).hexdigest()))
    bundle = offline_bundle(vib_id, vib, full_version, release_date, inner, epoch)
    os.makedirs(out_dir, exist_ok=True)
    for name, data in (("acme-esxi.vib", vib), ("acme-esxi-offline-bundle.zip", bundle)):
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(data)
    return vib_id


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", default=None, help="X.Y.Z (default: latest vX.Y.Z git tag)")
    parser.add_argument("--out", default=os.path.join(REPO, "artifacts"), help="output directory")
    args = parser.parse_args(argv)
    version = args.version or default_version()
    version = version[1:] if version.startswith("v") else version
    if not re.match(r"^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$", version):
        parser.error("version must be X.Y.Z, not %r" % version)
    vib_id = build(version, default_epoch(), args.out)
    print("Built %s in %s" % (vib_id, args.out))
    for name in ("acme-esxi.vib", "acme-esxi-offline-bundle.zip"):
        with open(os.path.join(args.out, name), "rb") as f:
            print("  %s  %s" % (hashlib.sha256(f.read()).hexdigest(), name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
