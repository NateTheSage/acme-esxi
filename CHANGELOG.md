# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Changed
- Supported versions: ESXi 7.0 and 8.0 with any update (tested on 7.0 U3 and 8.0 U3).

## 0.9.0 - 2026-12-21

Trial release of the reworked acme-esxi, for testing on real ESXi 7.0 U3 and 8.0 U3 hosts before 1.0.0.

A rework of the whole tool. Earlier builds re-issued a certificate on every run, and could install a broken one. See [ROADMAP.md](ROADMAP.md) for the full list of what was wrong and how it was checked.

### Added
- DNS-01 validation, so the host needs no inbound access: `acme-dns`, RFC 2136 dynamic update with TSIG, or a hook script (`CHALLENGE=dns-01`).
- External Account Binding (`EAB_KID`, `EAB_HMAC_KEY`), ACME profiles (`ACME_PROFILE`) and `CONTACT_EMAIL`.
- Renewal timing from the CA's ACME Renewal Information (ARI, RFC 9773), falling back to a third of the lifetime left; renewal orders name the certificate they replace.
- Commands: `force-renew`, `dry-run`, `status`, `revert`, `selftest`, `uninstall`.
- Certificate options: `KEY_TYPE`, `REUSE_KEY`, `EXTRA_SANS`.
- Validation of every new certificate before it is installed, a check that port 443 serves it, and automatic rollback if not.
- Config on a datastore (`/vmfs/volumes/<datastore>/acme-esxi/renew.cfg`), with state kept next to it; `renew.cfg.example` with every setting.
- Releases with `SHA256SUMS` and a signed build-provenance attestation, published only after a maintainer approves the complete draft.
- Docs: [DNS-01 setup](docs/dns-01.md), [private CAs](docs/private-ca.md), [troubleshooting](docs/troubleshooting.md), [security policy](SECURITY.md).

### Changed
- The config file is read as `KEY=value` data, never run as a shell script, and only if it is root-owned and not group- or world-writable.
- Checks daily at a random time per host (was weekly); the old weekly cron entry is replaced.
- New keys are RSA 2048 by default (was RSA 4096).
- `RENEW_DAYS` no longer defaults to 30; empty means "follow the CA".
- `REGENERATE_CERT` only replaces an expired or wrong-host certificate, never a valid one.
- The VIB is built by an in-repo script (`build/build_vib.py`) instead of VMware's discontinued `vibauthor`, and adds the sha-256 payload checksum ESXi 8 requires. Builds are reproducible.

### Fixed
- `renew.sh` syntax error and an inverted check that re-issued a certificate on every run.
- The CSR had no subjectAltName, which current CAs reject.
- Renewals could fail with `argument --replaces: expected one argument` when the certificate's ARI CertID started with `-`; option values are now passed as `--option=value`.
- "Is this our certificate?" now verifies the chain instead of matching the issuer's name.
- The vendored acme-tiny crashed with `CONTACT_EMAIL` against Let's Encrypt (accounts without `contact`), and could not parse OpenSSL 4.0 key output.

### Security
- The HTTP-01 challenge server no longer serves the install directory (which held the private keys). It listens on loopback only, answers only challenge tokens, and the `rhttpproxy` route exists only during validation.
- The `httpClient` firewall ruleset is closed again after each run if it was closed before.
- `/etc/vmware/ssl/castore.pem` is no longer overwritten.
- TLS to the CA, ARI and acme-dns: `https://` only, TLS 1.2+, trusted only through `SSL_CERT_FILE`.
- Secrets are passed through the environment, never on a command line, and redacted from all output.
- Keys are created with `umask 077` and kept in persistent state with mode 600.
- `DOMAIN` and `EXTRA_SANS` must be plain host names; anything else is refused before a CSR is made.

### Removed
- ESXi 6.x support (end of life; best-effort 6.5/6.7 support is planned, see the roadmap).
- The Docker/`vibauthor` build and the GitLab CI file.
