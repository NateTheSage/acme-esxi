# acme-esxi Roadmap to 1.0

Goal: ship acme-esxi as a **finished, low-maintenance product** for homelab ESXi users.
It should issue and renew certificates without anyone having to watch it.
It must work for hosts that are **not reachable from the internet**, and it should leave
the host no less secure than it found it.

Phases are ordered by dependency. Items marked **[verify]** need checking on a real ESXi host.

---

## Phase 0 — Known breakage (blocking)

Nothing else matters until these are fixed. Today the package can't issue a certificate.

| # | Problem | Where | Fix |
|---|---------|-------|-----|
| 0.1 | Shell syntax error: `if` without `; then`. The whole script fails to parse. | `renew.sh:113-116` | Rewrite the block. |
| 0.2 | Inverted logic: falls back to a self-signed cert only when `REGENERATE_CERT=false`. | `renew.sh:113` | Use `if [ "$REGENERATE_CERT" = true ]`. |
| 0.3 | Issuer check `OU="O=Let's Encrypt / CA"` matches no real issuer string, so every weekly run re-issues. That will hit Let's Encrypt rate limits. | `renew.sh:17,63` | Drop the issuer check. Decide "is this ours?" by verifying `rui.crt`'s chain against the configured CA bundle. |
| 0.4 | Leftover find-and-replace text ("Let's Encrypt / CA / CA"). | `renew.sh:73` | Clean up log messages. |
| 0.5 | GitHub Actions still references `w2c-letsencrypt-esxi.*`, uses retired `actions/*@v2`, and depends on the CentOS 6 `lamw/vibauthor` image (needs `vsyscall=emulate`). | `.github/workflows/ci.yml` | Replace. See Phase 4. |
| 0.6 | `create_vib.sh` checks for exit code `1`, but a missing tool returns `127`, so missing tools are never caught. | `build/create_vib.sh:12-22` | Use `command -v`. |
| 0.7 | `VIB_DATE` uses `%I` (12-hour clock) instead of `%M` (minutes). | `build/create_vib.sh:27` | Fix the format string. |
| 0.8 | Packages every file in the repo root (LICENSE, README, CI files) into `/opt`. | `build/create_vib.sh:83` | Use an explicit file manifest. |
| 0.9 | The bundled `ca-certificates.crt` (ISRG X1/X2 only) is used for both outbound TLS and to **overwrite** `castore.pem`. A private CA can't work, and ESXi's trust store gets clobbered. | `renew.sh:15,110` | Configure the CA bundle separately. Never overwrite `castore.pem` (see 3.6). |
| 0.10 | Errors `exit` with status 0, so cron and the user never learn about failures. | `renew.sh` (throughout) | Use non-zero exit codes and log at `daemon.err`. |
| 0.11 | **[verify]** Persistence. `/opt` lives on the ramdisk, so the **account key and any `/etc/acme-esxi/renew.cfg` are probably lost on reboot**. That means a new ACME account on every boot and lost settings. The README's "Persistent" claim is unproven. | `renew.sh:12,20` | Keep state somewhere persistent (see 1.2). |
| 0.12 | Only HTTP-01 is implemented, so the advertised "not exposed to the Internet" use case works only with a private ACME CA on the LAN. | design | DNS-01 support (Phase 2). Until then, correct the README. |

### Phase 0 status

Done on branch `claude/roadmap-1.0`. Every item below is checked by `tests/e2e-pebble.sh`, which runs `renew.sh` under BusyBox ash against Pebble on a mocked ESXi host. Run against the original script, the same test fails 6 checks.

| # | Status |
|---|--------|
| 0.1, 0.2, 0.4 | ✅ Fixed. |
| 0.3 | ✅ Fixed. The "is this ours?" test is now an `openssl verify` of the installed chain against `SSL_CERT_FILE`. Reproduced first: the original script re-issued on every run. |
| 0.5 | ◐ Lint (BusyBox `ash -n`, shellcheck) and end-to-end jobs added. Artifact names fixed and actions updated to current majors. The `vibauthor` build job is unverified until Phase 4 replaces it. |
| 0.6–0.8 | ✅ Fixed. The VIB payload is now exactly `renew.sh`, `acme_tiny.py`, `ca-certificates.crt` and the init script, checked with a stub `vibauthor`. |
| 0.9 | ✅ `castore.pem` is no longer overwritten. The CA bundle is configurable via `SSL_CERT_FILE` (now documented). |
| 0.10 | ✅ Fixed. Failures exit 1 and log at `daemon.err`. |
| 0.11 | ⏳ Open. Needs a real ESXi host; moved to 1.2. |
| 0.12 | ◐ README corrected and config documented. DNS-01 itself is Phase 2. |
| new | ✅ The CSR now carries the hostname in subjectAltName as well as CN (Pebble, and potentially other strict CAs, reject CN-only CSRs). The unused 350-line `openssl.cnf` was removed. |

---

## Phase 1 — Make the core correct

1.1 **Support matrix.** Officially target **ESXi 7.0 and 8.0, any update** (including the free 8.0 U3e edition), tested on 7.0 U3 and 8.0 U3, and drop 6.5/6.7, which have been end-of-life since 2022.
Test the Python baseline each version ships **[verify]**.

1.2 **Persistent state.** Store the config, account key and state somewhere that survives reboots and upgrades.
Options: ship `/etc/acme-esxi/` files in the VIB with ESXi's sticky-bit and `backup.sh` handling **[verify]**, or use a configurable path on a datastore.

1.3 **Replace `renew.sh` with a structured CLI.** Provide `acme-esxi {renew,status,force-renew,revert,selftest}`.
Use one shell entry point with strict error handling (`set -eu`), a `trap` for cleanup, and a lock file so cron and boot runs can't overlap.

1.4 **Validate before installing.** Check that the key matches the certificate, the SANs match the hostname, the chain verifies against the configured CA, and the certificate is currently valid.
Back up the existing `rui.crt` and `rui.key` first, and **roll back automatically** if `hostd` or `rhttpproxy` fails to come back.

1.5 **Explicit service restarts.** Replace the `for s in /etc/init.d/*; do $s | grep ssl_reset` loop, which runs every init script on the host with no arguments, with explicit restarts of `hostd` and `rhttpproxy` (plus anything else confirmed necessary **[verify]**).

1.6 **Clean uninstall.** `remove` should restore the backed-up original certificate (or regenerate it, depending on config), delete the cron entry and the proxy endpoint, and leave no state behind unless the user asks to keep it.

1.7 **Renewal timing that survives shorter lifetimes.** Let's Encrypt's default lifetime drops to 64 days on 2027-02-10 and to 45 days on 2028-02-16.
Replace the fixed `RENEW_DAYS=30` with **ARI (ACME Renewal Information)**, falling back to "renew at ⅓ of lifetime remaining".
Run the check daily instead of weekly, with a random delay so hosts don't all hit the CA at once.

### Phase 1 status

Done on branch `phase-1`. Covered by `tests/e2e-pebble.sh` (56 checks against Pebble, run under BusyBox ash) and `tests/test_helper.py` (13 unit tests). Three deliberately broken variants were each caught: the old run-every-init-script reload loop, a missing rollback, and ignoring ARI.

| # | Status |
|---|--------|
| 1.1 | ✅ Documented: 7.0 and 8.0, any update (tested on 7.0 U3 and 8.0 U3), 6.x dropped. The helpers need Python 3.5+ (checked with `vermin` in CI). **[verify]** on real hosts. |
| 1.2 | ◐ Config is also found at `<datastore>/acme-esxi/renew.cfg`, and state (account key, backups, last result) lives next to the config. `status` and `selftest` warn when state is not on a datastore. Whether `/etc/acme-esxi` itself persists is still **[verify]**. |
| 1.3 | ✅ `renew.sh renew\|force-renew\|status\|revert\|selftest\|uninstall`, `set -eu`, cleanup `trap`, and a lock in `/var/run` (exit 75 when held, stale locks recovered). |
| 1.4 | ✅ New certs must match the key and host name, chain to `SSL_CERT_FILE` and be unexpired. Backups go to `backup/original.*` (pre-acme-esxi) and `backup/previous.*`. Port 443 is checked and the install rolled back if the new cert isn't served. |
| 1.5 | ✅ Only init scripts that mention `ssl_reset` are called; if none do, `hostd` and `rhttpproxy` are restarted. **[verify]** which ESXi scripts qualify. |
| 1.6 | ✅ `uninstall` (run by VIB removal) removes the cron job and proxy route and restores the original cert. **Deviation:** the account key and backups are *kept*, because ESXi may run `remove` during a VIB upgrade **[verify]**. |
| 1.7 | ✅ ARI (RFC 9773) via `acme_esxi_helper.py`, falling back to ⅓ of lifetime; `RENEW_DAYS` still overrides. Runs daily at a random time per host; old weekly entries are migrated. |
| also | Challenge files are served from a temporary web root, so keys are no longer exposed by the challenge server (part of 3.1). `REGENERATE_CERT` now only replaces an expired or wrong-host certificate, never a valid one. The account key moves out of the ramdisk. |

### Real-host checklist (needs an ESXi 7.0 U3 and 8.0 U3 host)

1. Does `/etc/acme-esxi/` survive a reboot? (If not, document datastore config as required.)
2. Which `/etc/init.d` scripts contain `ssl_reset`, and does calling them make port 443 serve the new cert without a `hostd` restart?
3. Are `openssl s_client`, `pidof`, `crond` and `logger` available as used, and does BusyBox `kill -HUP` stop `crond`?
4. Does the VIB `remove` hook run on upgrade as well as removal?
5. Does `rhttpproxy` forward `/.well-known/acme-challenge` to `localhost:8120` (so the challenge server can bind to 127.0.0.1 in Phase 3)?
6. With `execInstalledOnly` on (8.x default), does `/bin/sh /opt/acme-esxi/renew.sh` still run, both from cron and at boot?
7. Is `httpClient` disabled by default, and does `esxcli network firewall ruleset list -r httpClient` print the `Name Enabled` table that `renew.sh` reads?
8. How long does the host client drop out when `rhttpproxy` restarts to add and remove the HTTP-01 route?
9. Does the host client keep working with an EC key (`KEY_TYPE=ec-p256`)?
10. Do the VIB and the offline bundle from `build/build_vib.py` install (`esxcli software vib install -v` and `-d`) and remove cleanly, with ESXi accepting their checksums?

---

## Phase 2 — Features and options

2.1 **DNS-01 validation.** This is the feature that delivers on the README's promise. Proposed order:
   - **Hook interface.** `dns_hook add|del <fqdn> <txt>` runs a user-supplied script, which works with any provider.
   - **Built-in acme-dns client** (just HTTP and JSON, easy in pure Python). The user CNAMEs `_acme-challenge.esxi.lan.example.com` to an acme-dns instance, so ESXi never holds a credential that can change the real DNS zone. This is the recommended path for internal hosts.
   - Optional built-in clients for one or two popular providers (for example Cloudflare, or RFC 2136 with TSIG), but only if they can be done without third-party Python packages.

2.2 **HTTP-01 kept as an option**, mainly for LAN-only private CAs, hardened as described in 3.1–3.3.

2.3 **Private CA support as a first-class mode.** Add config for the directory URL, a CA bundle used for outbound TLS, and **External Account Binding (EAB)**, which step-ca, some enterprise CAs and ZeroSSL require.

2.4 **Certificate options:**
   - Key type ECDSA P-256 (default) or RSA 2048/3072. Today it generates RSA 4096 on every run, which is slow on small hosts.
   - Option to reuse the key across renewals.
   - Extra SANs (short hostname, aliases).
   - ACME profile selection (Let's Encrypt `classic` / `tlsserver` / `shortlived`).
   - Optional contact email.

2.5 **Operational options:**
   - Staging toggle.
   - `--dry-run`, which uses staging and installs nothing.
   - `status`, which shows the current certificate, issuer, expiry, next check and last result.
   - Logs to syslog with clear tags so they show up in the host client.

2.6 **Configuration file.** Document every key. Parse it as `KEY=value` data rather than `source`-ing it (see 3.5). Provide an example config in the package.

### Phase 2 status

Done on branch `phase-2`, with `acme_tiny.py` extended in place (open decision 1) and RFC 2136 added as a built-in provider (open decision 3). `tests/e2e-pebble.sh` now runs against two Pebble instances (one requiring EAB) and a real BIND server instead of `pebble-challtestsrv`: 104 checks. `tests/test_dns.py` adds 19 unit tests (32 in all). Four deliberately broken variants were each caught: an RFC 2136 provider that never publishes, a config parser that expands `$(...)`, one that keeps a trailing comment after a quoted value, and an EAB key passed on the command line.

| # | Status |
|---|--------|
| 2.1 | ✅ `CHALLENGE=dns-01` with `DNS_PROVIDER=acme-dns`, `rfc2136` (TSIG hmac-sha256/384/512, UDP with TCP fallback, zone found from the SOA, waits until the server shows the record) or `hook`. New stdlib-only module `acme_esxi_dns.py`; `selftest` checks the provider, and for RFC 2136 sends a TSIG-signed query, so a wrong key is caught before renewal time. Records are removed after validation, also on failure. |
| 2.2 | ✅ HTTP-01 stays the default. Hardening is Phase 3. |
| 2.3 | ✅ `EAB_KID`/`EAB_HMAC_KEY` (HS256, RFC 8555 7.3.4); a CA that requires EAB without it configured gives a clear error. `DIRECTORY_URL` and `SSL_CERT_FILE` as before. |
| 2.4 | ✅ `KEY_TYPE`, `REUSE_KEY`, `EXTRA_SANS`, `ACME_PROFILE` (checked against the directory's `meta.profiles`), `CONTACT_EMAIL`. **Deviation:** the default is RSA 2048, not ECDSA P-256, because VMware documents only RSA keys for ESXi. EC keys work but log a warning; **[verify]** on real hosts. Also added: ARI `replaces` on renewal orders, with a retry without it if the CA refuses (e.g. `alreadyReplaced` after a revert). |
| 2.5 | ✅ `dry-run` (Let's Encrypt staging when using Let's Encrypt production, or `DRY_RUN_DIRECTORY_URL`). `status` and syslog were done in Phase 1; `status` now shows names, key type and profile. Errors from the ACME client are one line instead of a traceback. |
| 2.6 | ✅ Parsed as data with a whitelist of settings; quoted values, trailing comments and `export` are accepted, and unknown settings warned about. Refused unless root-owned and not group/world-writable (this is also 3.5). Every key is in the README and in `renew.cfg.example`, which is packaged. |

---

## Phase 3 — Security review

ESXi is a locked-down appliance and this package runs as root on it, so the bar is "no new attack surface beyond the minimum needed for the duration of validation."

| # | Concern | Today | Target |
|---|---------|-------|--------|
| 3.1 | The challenge web server serves the **entire install dir, including private keys**. | `python -m http.server 8120` in `$LOCALDIR` | Serve only the challenge directory, bound to `127.0.0.1`, and allow only `GET` on `/.well-known/acme-challenge/<token>`. |
| 3.2 | The challenge route is permanently added to `rhttpproxy` endpoints. | `endpoints.conf`, never removed | Add it only during validation and remove it afterwards. Prefer DNS-01, which needs no inbound path at all. |
| 3.3 | The `httpClient` firewall ruleset is enabled and **never turned off**. It allows all outbound HTTP/HTTPS. | `renew.sh:94` | Restore the previous state after the run, or ship a dedicated narrow ruleset in the VIB **[verify]**. |
| 3.4 | The challenge server is killed with `kill -9` and leaks if the script fails. | `renew.sh:102` | `trap` cleanup on every exit path. |
| 3.5 | Config is `source`d as shell, so whoever can write it runs code as root. | `renew.sh:28-34` | Parse it as data, refuse to read a file that isn't root-owned with mode 0600, and give DNS credentials the same permissions. ✅ Done in Phase 2 (2.6). |
| 3.6 | ESXi's `castore.pem` is overwritten with the bundled roots. | `renew.sh:110` | Don't touch it by default. Offer an opt-in *append* for private CA roots only. |
| 3.7 | Key handling: keys are written before `chmod`, live in `/opt`, and the account key may be regenerated every boot. | `renew.sh:87-91` | Set `umask 077` before creating anything, and store keys in persistent state with mode 0600. |
| 3.8 | Weak TLS posture toward the CA. | the bundle *is* the only trust | Always verify TLS with no insecure flag, and pin the configurable CA bundle for private CAs. |
| 3.9 | Unsigned community VIB. Installing means lowering the host acceptance level, and **on 8.x `execInstalledOnly` is on by default** **[verify]**: scripts installed from the VIB may be fine, but anything executed from writable paths is not. | packaging | Run nothing from writable locations. Document the acceptance-level trade-off honestly. Publish checksums and signed release artifacts. |
| 3.10 | Supply chain: an unmaintained third-party Docker image builds the release, and the vendored `acme_tiny.py` has no version pin. | `build/Dockerfile` | Build the VIB with an in-repo script (no `vibauthor`). Pin and attribute the vendored ACME client. Make builds reproducible. |
| 3.11 | Secrets may end up in logs (EAB keys, DNS tokens, ACME error bodies). | n/a yet | Redact them, and test that redaction works. |

### Phase 3 status

Done on branch `phase-3`. `tests/e2e-pebble.sh` now has 113 checks, including a final one that no secret appears in any output or syslog line across all runs. Unit tests: 41. Four deliberately broken variants were each caught: a proxy route that stays after validation, a firewall ruleset that is never closed again, redaction turned off, and a challenge server that serves any path.

| # | Status |
|---|--------|
| 3.1 | ✅ `acme_esxi_helper.py serve`: binds `127.0.0.1` and `::1` only, answers only `GET`/`HEAD` for `/.well-known/acme-challenge/<token>` (token characters checked, no traversal, no listing), `405` for other methods. **[verify]** that `rhttpproxy`'s `local` target reaches it (checklist item 5). |
| 3.2 | ✅ The route is added for HTTP-01 validation only and removed right after it, on success or failure (and by the exit trap). A permanent route from an older version is removed on the next run. Costs two `rhttpproxy` restarts per HTTP-01 renewal. |
| 3.3 | ✅ `httpClient` is opened at the start of a run and closed at the end if it was closed before; an admin-enabled ruleset is left alone. **Deviation:** no dedicated narrow ruleset yet, since a custom firewall ruleset in a VIB needs **[verify]** on real hosts; moved to Phase 4. `selftest` warns when `RFC2136_PORT` is not 53. |
| 3.4 | ✅ (Phase 1) One cleanup trap stops the challenge server, removes the route, restores the firewall and removes work files on every exit path. |
| 3.5 | ✅ (Phase 2) |
| 3.6 | ✅ (Phase 0) `castore.pem` is never touched. **Deviation:** no opt-in append, because acme-esxi uses `SSL_CERT_FILE` for its own TLS and nothing else on the host needs the private root. |
| 3.7 | ✅ (Phase 1) `umask 077`; account and reusable keys in `STATE_DIR` with mode 600. |
| 3.8 | ✅ One TLS context everywhere (`acme_tiny.py`, helper, acme-dns): `SSL_CERT_FILE` only, hostname checked, TLS 1.2+. `https://` required for the directory, every CA request, ARI and acme-dns; plain HTTP only for the HTTP-01 self-check. |
| 3.9 | ◐ Nothing executes from writable paths; the DNS hook runs via `/bin/sh` so `execInstalledOnly` doesn't block it. README documents the acceptance-level trade-off and that Secure Boot hosts can't install community VIBs. Releases publish `SHA256SUMS`. Signed artifacts are Phase 4. |
| 3.10 | ◐ `acme_tiny.py` is pinned and attributed: acme-tiny 5.0.1 (commit `1858f68`), plus two later upstream fixes now ported: accounts without `contact` (Let's Encrypt stopped echoing contacts in 2025, which made `CONTACT_EMAIL` crash against production) and OpenSSL 4.0 key output. Replacing `vibauthor` and reproducible builds stay in Phase 4. |
| 3.11 | ✅ `EAB_HMAC_KEY`, `ACMEDNS_PASSWORD` and `RFC2136_TSIG_SECRET` are redacted from all client and DNS-helper output, including server error bodies; tested with an acme-dns stand-in that echoes the key back. |

---

## Phase 4 — Build, test and release

4.1 **Replace `vibauthor`.** Generate `descriptor.xml` and the vgz payload with a small in-repo script that writes the SHA-256 checksums ESXi 8 requires, then wrap the result in an offline bundle (zip). It should run on any Linux CI runner with no Docker and no `vsyscall` hacks. Make the build reproducible (fixed timestamps and file order), and sign release artifacts (e.g. GitHub artifact attestations) next to the `SHA256SUMS` added in Phase 3.

4.1a **Narrow firewall ruleset (from 3.3).** Ship `/etc/vmware/firewall/acme-esxi.xml` with outbound TCP 443 (and 53/UDP+TCP for a non-standard RFC 2136 port, if configured) instead of using `httpClient`, if a VIB can add one on 7.0 U3 and 8.0 U3 **[verify]**.

4.2 **CI (GitHub Actions, current action versions):**
   - `shellcheck` with `sh -n` targeting BusyBox `ash`.
   - Python lint and unit tests.
   - **Integration tests against Pebble** (Let's Encrypt's test ACME server) and a mock acme-dns, using a fake ESXi filesystem layout.
   - VIB build, with release on tag.

4.3 **Manual test matrix per release:** ESXi 7.0 U3 and 8.0 U3 (nested VMs are fine), covering install, issue, reboot persistence, renew, upgrade and remove, for each validation mode.

4.4 **Docs in-repo** (replacing the wiki reference): README with install, configure, verify and uninstall steps; a `docs/` folder covering DNS-01 setup (acme-dns walkthrough), private CA, troubleshooting, and **Security considerations**; plus a CHANGELOG.

4.5 **Housekeeping:**
   - Clean up the CI files: remove `.gitlab-ci.yml` or keep it working.
   - Correct the copyright and credit lines (Johannes Feichtner/w2c, acme-tiny's MIT license).
   - Add `SECURITY.md` explaining how to report issues.
   - Fix `.gitignore`.

### Phase 4 status

Done on branch `phase-4`, plus a final security audit. `tests/e2e-pebble.sh` has 115 checks, unit tests 49, and `tests/check-vib.sh` 10.

| # | Status |
|---|--------|
| 4.1 | ✅ `build/build_vib.py` writes the VIB (ar archive, `descriptor.xml`, vmtar payload) and the offline bundle with Python's standard library only, on any Linux runner. The descriptor carries the `sha-256` checksum over the uncompressed payload that ESXi 8 requires and `vibauthor` never wrote, which probably made the old builds fail to install on 8.x. Builds are reproducible (`SOURCE_DATE_EPOCH`, sorted entries, fixed timestamps): CI builds twice and compares. `tests/check-vib.sh` checks the result against VMware's own vibtools from the `vibauthor` image, run in a chroot without Docker: same file list, modes and contents as a `vibauthor` build, `vmtar` reads the payload, checksums recompute, `esximage` parses the VIB and the bundle. Tagged releases carry GitHub build-provenance attestations next to `SHA256SUMS`. **[verify]** install of the bundle on 7.0 U3 and 8.0 U3 (checklist item 10). |
| 4.1a | ⏸ Deferred: a firewall ruleset shipped in a VIB needs a real host to check that it loads and survives a reboot. `httpClient` stays, opened and closed per run (3.3). |
| 4.2 | ✅ GitHub Actions, every action pinned to a commit SHA and kept current by Dependabot: shellcheck and `busybox ash -n`, Python unit tests, the Pebble/BIND/acme-dns e2e suite, VIB build plus `check-vib.sh` on every push. Releases (the **Release** button in `release.yml`, or a pushed `vX.Y.Z` tag) rerun those jobs, tag the commit, create a complete, attested draft with the CHANGELOG section as notes, and publish it only after approval of the `release` environment, because releases are immutable ([docs/releasing.md](docs/releasing.md)). Read-only token by default; only the release jobs can write. `.gitlab-ci.yml` removed. |
| 4.3 | ☐ Manual, per release: run the real-host checklist under Phase 1 on 7.0 U3 and 8.0 U3, once per validation mode (HTTP-01, RFC 2136, acme-dns, hook), and add upgrade from the previous release and a reboot between renewals. Needs the owner's hosts. |
| 4.4 | ✅ README install/configure/verify/uninstall, `docs/dns-01.md`, `docs/private-ca.md`, `docs/troubleshooting.md`, `SECURITY.md`, `CHANGELOG.md`. |
| 4.5 | ✅ `.gitlab-ci.yml`, `build/Dockerfile` and `build/create_vib.sh` removed; credits corrected (Johannes Feichtner / w2c for the original scripts, the full acme-tiny MIT notice in `acme_tiny.py`); `.gitignore` fixed. |

**Final security audit.** CodeQL (`python` and `actions`, default and security-and-quality suites) is clean. Fixed: the challenge server now opens only a file it found by listing its directory, never a path built from the request; secret redaction no longer passes the secret value into its output; an unused import, an unexplained `except: pass` and a mixed-return handler; an unpinned release action. Found by hand: `EXTRA_SANS` was not validated, so a `*` could expand against files and a `,IP:…` could add entries to the CSR. Names are now checked (letters, digits, `-`, `.`), globbing is off while splitting them, and `selftest` reports a bad name. The builder also rejects a version that is not `X.Y.Z`, since it goes into file names.

---

## Definition of "finished" (1.0)

- Every Phase 0–4 item is done or explicitly deferred.
- An install on a clean 7.0 U3 and 8.0 U3 host survives a reboot and two renewals, and uninstalls cleanly.
- No inbound exposure is required (DNS-01), and HTTP-01 leaves nothing open afterwards.
- The README says plainly what is supported. After 1.0 the project moves to **maintenance mode**: fixes only for CA protocol changes and ESXi breakage.

## Later

- `KEY_TYPE=rsa-8192` (or any RSA size from 2048 to 8192, which VMware documents for ESXi), for users who want a larger key than 4096. Generating an 8192-bit key on a small host takes minutes, so it should log that it is slow.

### Best-effort support for ESXi 6.5 and 6.7 (after 1.0)

Both are end-of-life, but some homelabs still run them. No separate backport looks necessary: the code already targets Python 3.5 and OpenSSL 1.0.x for ESXi 7.0. Reported versions (from a third-party blog, not VMware docs): Python 3.5.6 on 6.5 U3 and 3.5.10 on 6.7 U3. ESXi 7.0 uses the OpenSSL 1.0.2 series, and 6.7 points to 1.0.2k too. Every `openssl` command and option the scripts use exists in 1.0.2.

1. **Confirm on real hosts** (needs 6.5 U3 and 6.7 U3 installers): `python3 --version; openssl version`, then the real-host checklist above. 6.x has no `execInstalledOnly`, but check which `/etc/init.d` scripts handle `ssl_reset`, the `endpoints.conf` format, and the `esxcli network firewall ruleset list` output.
2. **CI:** run the unit tests (and if possible the e2e test) on Python 3.5 with OpenSSL 1.0.2 or 1.1.0, e.g. in a `python:3.5` container, so the 3.5 floor is actually tested and not only checked by `vermin`.
3. **Docs:** list 6.5/6.7 in the README as "best effort, untested by maintainers" rather than supported, with a known-issues note for anything the host tests turn up.
4. **Out of scope:** ESXi 6.0 and earlier ship Python 2.7, which would need a real port of the helpers.

## Open decisions

1. ~~**ACME client:**~~ **Decided:** extend the vendored `acme_tiny.py` (done in Phase 2).
2. ~~**Support floor:**~~ **Decided:** all updates of 7.0 and 8.0 are supported, tested on 7.0 U3 and 8.0 U3 (earlier updates ship the same tooling). 6.5/6.7: best effort after 1.0 (see "Later"); 6.0 and earlier: out of scope.
3. ~~**Built-in DNS providers:**~~ **Decided:** hook, acme-dns and RFC 2136 (done in Phase 2). Provider-specific APIs (Cloudflare etc.) stay out of scope; the hook covers them.
