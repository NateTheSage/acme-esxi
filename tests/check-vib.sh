#!/bin/bash
#
# Checks build/build_vib.py's output against VMware's own vibtools (vibauthor
# 6.0, from the lamw/vibauthor image, run in a chroot; no Docker daemon needed):
#   - the payload converts back with VMware's vmtar to the same file tree, with
#     the same modes, as vibauthor's own payload built from the same files
#   - esximage parses the VIB and loads the offline bundle, and the bundle
#     records the VIB's checksum
#   - every payload digest in descriptor.xml is correct (recomputed here)
#   - the descriptor passes VMware's community extensibility rules (RelaxNG),
#     as vibauthor's does
#   - two builds are byte-identical
#
# Requirements: Linux, root (chroot), python3, curl, ar, tar, xmllint.
# Usage: sudo tests/check-vib.sh [ROOTFS_DIR]   (the image is fetched once into it)

set -euo pipefail

REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
ROOTFS=${1:-${VIBAUTHOR_ROOTFS:-/var/tmp/vibauthor-rootfs}}
VT=/opt/vmware/vibtools-6.0.0-847598
FAILURES=0
pass() { echo "  ok:   $*"; }
fail() { echo "  FAIL: $*"; FAILURES=$((FAILURES + 1)); }

[ "$(id -u)" = 0 ] || { echo "must run as root (chroot)"; exit 2; }
for t in python3 curl ar tar xmllint; do command -v "$t" > /dev/null || { echo "missing required tool: $t"; exit 2; }; done

# --- vibtools rootfs from Docker Hub (registry API, no daemon) ----------------------
if [ ! -x "$ROOTFS$VT/bin/vmtar" ]; then
  echo "Fetching lamw/vibauthor into $ROOTFS ..."
  mkdir -p "$ROOTFS"
  token=$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:lamw/vibauthor:pull" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')
  curl -fsS -H "Authorization: Bearer $token" -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
    https://registry-1.docker.io/v2/lamw/vibauthor/manifests/latest > "$ROOTFS.manifest.json"
  for digest in $(python3 -c 'import json, sys; [print(l["digest"]) for l in json.load(open(sys.argv[1]))["layers"]]' "$ROOTFS.manifest.json"); do
    curl -fsSL -H "Authorization: Bearer $token" "https://registry-1.docker.io/v2/lamw/vibauthor/blobs/$digest" |
      tar -xz -C "$ROOTFS" 2> /dev/null || true
  done
  [ -x "$ROOTFS$VT/bin/vmtar" ] || { echo "could not unpack vibtools"; exit 2; }
fi
run_chroot() { chroot "$ROOTFS" "$@"; }
run_chroot /usr/bin/python -c 'pass' || { echo "the image's python does not run here (vsyscall?)"; exit 2; }

W="$ROOTFS/work.$$"
mkdir "$W"
cleanup() { rm -rf -- "$W"; }
trap cleanup EXIT
J=/work.$$

# --- our build, twice ---------------------------------------------------------------
echo "== build"
SOURCE_DATE_EPOCH=1700000000 python3 "$REPO/build/build_vib.py" --version 1.2.3 --out "$W/mine" > /dev/null
SOURCE_DATE_EPOCH=1700000000 python3 "$REPO/build/build_vib.py" --version 1.2.3 --out "$W/again" > /dev/null
if cmp -s "$W/mine/acme-esxi.vib" "$W/again/acme-esxi.vib" &&
   cmp -s "$W/mine/acme-esxi-offline-bundle.zip" "$W/again/acme-esxi-offline-bundle.zip"; then
  pass "two builds are byte-identical"
else
  fail "builds are not reproducible"
fi

# --- vibauthor's build of the same files --------------------------------------------------
mkdir -p "$W/stage"
python3 - "$REPO" "$W/stage" << 'PY'
import os, sys, shutil
sys.path.insert(0, os.path.join(sys.argv[1], "build"))
import build_vib as b
stage = sys.argv[2]
for path, src, mode in b.FILES:
    dst = os.path.join(stage, "payloads", "payload1", path)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(os.path.join(sys.argv[1], src), dst)
    os.chmod(dst, mode)
with open(os.path.join(stage, "descriptor.xml"), "w") as f:
    f.write("<vib version=\"5.0\"><type>bootbank</type><name>%s</name><version>1.2.3-0.0.0</version>"
            "<vendor>%s</vendor><summary>s</summary><description>d</description>"
            "<release-date>2023-11-14T22:13:20</release-date><urls/><relationships><depends/><conflicts/>"
            "<replaces/><provides/><compatibleWith/></relationships><software-tags/><system-requires>"
            "<maintenance-mode>false</maintenance-mode></system-requires><file-list></file-list>"
            "<acceptance-level>community</acceptance-level><live-install-allowed>true</live-install-allowed>"
            "<live-remove-allowed>true</live-remove-allowed><cimom-restart>false</cimom-restart>"
            "<stateless-ready>true</stateless-ready><overlay>false</overlay><payloads>"
            "<payload name=\"payload1\" type=\"vgz\"></payload></payloads></vib>" % (b.NAME, b.VENDOR))
PY
run_chroot /usr/bin/python "$VT/bin/vibauthor" -C -t "$J/stage" -v "$J/ref.vib" -f > "$W/vibauthor.log" 2>&1 ||
  { cat "$W/vibauthor.log"; echo "vibauthor failed"; exit 2; }

# --- payload: vmtar round trip, compared with vibauthor's ------------------------------------
echo "== payload"
for v in mine ref; do
  f=$W/mine/acme-esxi.vib; [ "$v" = ref ] && f=$W/ref.vib
  (cd "$W" && ar p "$f" payload1 > "$v.vgz")
  if run_chroot "$VT/bin/vmtar" -x "$J/$v.vgz" -o "$J/$v.tar" > /dev/null 2>&1; then
    tar -tvf "$W/$v.tar" | awk '{print $1, $2, $3, $6}' | sort > "$W/$v.list"
    mkdir "$W/$v.tree" && tar -xf "$W/$v.tar" -C "$W/$v.tree"
  else
    fail "VMware vmtar cannot read the $v payload"
  fi
done
if [ -s "$W/mine.list" ]; then pass "VMware vmtar converts our payload"; fi
if cmp -s "$W/mine.list" "$W/ref.list"; then pass "same entries, modes and owners as vibauthor's payload"; else
  fail "entries differ from vibauthor's payload"; diff "$W/ref.list" "$W/mine.list" | head; fi
if diff -r "$W/mine.tree" "$W/ref.tree" > /dev/null; then pass "same file contents as vibauthor's payload"; else
  fail "file contents differ from vibauthor's payload"; fi
# Independent of build_vib.py's own tables: only the two scripts are executable.
if [ -s "$W/mine.list" ] && awk '
    $4 ~ /\/$/ { if ($1 != "drwxr-xr-x") bad = 1; next }
    $4 == "etc/init.d/acme-esxi" || $4 == "opt/acme-esxi/renew.sh" { if ($1 != "-rwxr-xr-x") bad = 1; next }
    { if ($1 != "-rw-r--r--") bad = 1 }
    END { exit bad }' "$W/mine.list" && grep -q " root/root .*opt/acme-esxi/renew.sh$" "$W/mine.list"; then
  pass "modes: scripts 755, other files 644, directories 755, owned by root"
else
  fail "unexpected modes or owners in the payload"; cat "$W/mine.list"
fi
# vibauthor's layout: file contents start on 512-byte boundaries.
if python3 - "$W/mine.vgz" << 'PY'
import gzip, struct, sys
raw = gzip.decompress(open(sys.argv[1], "rb").read())
pos = 0
while raw[pos] != 0:
    h = raw[pos:pos + 512]
    if h[156:157] == b"0":
        assert struct.unpack_from("<I", h, 496)[0] % 512 == 0, h[:100].rstrip(b"\0")
    pos += 512
PY
then pass "file contents aligned to 512 bytes, as vibauthor writes them"; else fail "payload alignment"; fi

# --- descriptor digests ------------------------------------------------------------------
echo "== descriptor"
(cd "$W" && ar p mine/acme-esxi.vib descriptor.xml > mine.xml)
if python3 - "$W/mine.xml" "$W/mine.vgz" << 'PY'
import gzip, hashlib, sys
import xml.etree.ElementTree as ET
payload = open(sys.argv[2], "rb").read()
raw = gzip.decompress(payload)
p = ET.parse(sys.argv[1]).find("payloads/payload")
assert int(p.get("size")) == len(payload), "size"
seen = set()
for c in p.findall("checksum"):
    kind, proc = c.get("checksum-type"), c.get("verify-process", "")
    data = raw if proc == "gunzip" else payload
    want = hashlib.new(kind.replace("-", ""), data).hexdigest()
    assert c.text == want, "%s %s" % (kind, proc)
    seen.add((kind, proc))
assert ("sha-256", "gunzip") in seen, "no sha-256 gunzip checksum (ESXi 8 needs it)"
PY
then pass "payload size and sha-256, sha-256/gunzip, sha-1/gunzip digests are correct"; else fail "descriptor digests"; fi
# file-list is newer than vibtools 6.0's schema (vibauthor's own output fails on it too).
sed 's|<file-list>.*</file-list>||' "$W/mine.xml" > "$W/mine-nofl.xml"
if xmllint --noout --relaxng "$ROOTFS$VT/schemas/vib20-extensibility.rng" "$W/mine-nofl.xml" 2> /dev/null; then
  pass "passes VMware's community extensibility rules"
else
  fail "VMware's community extensibility rules"
fi

# --- esximage: VIB and offline bundle ---------------------------------------------------------
echo "== esximage"
cat > "$W/esx.py" << 'PY'
import sys
sys.path.insert(0, '/opt/vmware/vibtools-6.0.0-847598/lib')
from vmware.esximage import Vib, OfflineBundle
v = Vib.ArFileVib.FromFile(sys.argv[1])
assert v.id == "natethesage_bootbank_acme-esxi_1.2.3-0.0.0", v.id
assert v.acceptancelevel == "community"
assert len(v.filelist) == int(sys.argv[3]), v.filelist
n = sum(1 for _ in v.IterPayloads())
assert n == 1
b = OfflineBundle.OfflineBundle(sys.argv[2])
b.Load()
bv = b.vibs[v.id]
print bv.checksum.checksum
PY
if sha=$(run_chroot /usr/bin/python "$J/esx.py" "$J/mine/acme-esxi.vib" "$J/mine/acme-esxi-offline-bundle.zip" \
    "$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import build_vib; print(len(build_vib.FILES))' "$REPO/build")" 2> "$W/esx.err"); then
  pass "esximage parses the VIB and loads the offline bundle"
  if [ "$sha" = "$(sha256sum "$W/mine/acme-esxi.vib" | cut -d' ' -f1)" ]; then
    pass "the bundle's metadata has the VIB's sha-256"
  else
    fail "bundle metadata checksum ($sha) does not match the VIB"
  fi
else
  fail "esximage: $(tail -1 "$W/esx.err")"
fi

echo
if [ "$FAILURES" -gt 0 ]; then echo "$FAILURES check(s) failed."; exit 1; fi
echo "All checks passed."
