# Building the acme-esxi VIB

```bash
build/build.sh            # or: python3 build/build_vib.py [--version X.Y.Z] [--out DIR]
```

This writes `artifacts/acme-esxi.vib` and `artifacts/acme-esxi-offline-bundle.zip` and prints their SHA-256. It needs only git and Python 3.6+: no Docker and no VMware tools.

- **Version:** the latest `vX.Y.Z` git tag (without the `v`), else `0.0.1`, unless `--version` is given. The VIB version is `X.Y.Z-0.0.0`.
- **Contents:** exactly the files listed in `FILES` in `build_vib.py`, installed to `/opt/acme-esxi` and `/etc/init.d/acme-esxi`.
- **Reproducible:** every timestamp comes from `SOURCE_DATE_EPOCH` (default: the last commit's time), and entries are written in a fixed order, so the same commit always gives byte-identical files.
- **Unsigned, `community` acceptance level.** See "Security" in the main README.

## Format

`build_vib.py` writes the layout VMware's `vibauthor` produces:

| Part | Content |
|------|---------|
| VIB | `ar` archive with `descriptor.xml`, an empty `sig.pkcs7` (unsigned) and `payload1` |
| `payload1` | type `vgz`: gzip of a *vmtar* stream (tar headers marked `visor`, all headers first, then the 512-byte-aligned file contents, each header holding its file's offset at byte 496) |
| `descriptor.xml` | metadata, the file list, and payload checksums: sha-256 of the stored payload, plus sha-256 and sha-1 of the uncompressed payload. ESXi 8 requires the sha-256 one, which `vibauthor` never wrote |
| offline bundle | depot zip: `index.xml`, `vendor-index.xml`, `metadata.zip` (bulletin and VIB metadata) and `vib20/acme-esxi/<vib id>.vib` |

## Checking the output

`sudo tests/check-vib.sh` (run in CI on every push) checks a build against VMware's own vibtools 6.0, taken from the `lamw/vibauthor` image and run in a chroot (no Docker daemon needed):

- VMware's `vmtar` reads the payload back to the same files, modes and owners as `vibauthor`'s own build of the same files;
- esximage parses the VIB and loads the offline bundle;
- every checksum in `descriptor.xml` is correct;
- the descriptor passes VMware's community extensibility rules;
- two builds are byte-identical.

What it can't check is ESXi 7.0 U3 / 8.0 U3 itself: installing on a real host is on the release checklist in [ROADMAP.md](../ROADMAP.md).
