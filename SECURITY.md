# Security policy

acme-esxi runs as root on ESXi hosts and handles private keys and DNS or CA credentials, so security reports are welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead: on the repository's **Security** tab, choose **Report a vulnerability**. If that option is not shown, open an issue that says only that you have a security report and would like a private contact, without any details.

Please include the acme-esxi version (or commit), the ESXi version, and steps to reproduce. You can expect a first answer within two weeks. This is a volunteer-maintained project in maintenance mode, so fixes are released as time allows, with priority on anything that exposes keys or credentials or lets the host be reached in a way it otherwise couldn't.

## Supported versions

Only the latest release gets security fixes.

## Scope

In scope: the scripts in this repository and the VIB and offline bundle built from them (`build/build_vib.py`).

Out of scope: ESXi itself, the ACME CA, acme-dns or DNS servers you point acme-esxi at, and the inherent trade-off of installing an unsigned community-supported VIB (see "Security" in the [README](README.md)).

## Verifying a release

Each release publishes `SHA256SUMS` and a signed build-provenance attestation:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

```bash
gh attestation verify acme-esxi.vib --repo NateTheSage/acme-esxi
```
