<p align="center">
  <a href="https://natethesage.github.io/acme-esxi/"><img src="site/mark.svg" alt="acme-esxi" width="96" height="96"></a>
</p>

<h1 align="center">acme-esxi</h1>

<p align="center"><strong>Let's Encrypt and other ACME certificates for standalone VMware ESXi hosts, renewed automatically.</strong></p>

<p align="center">
  <a href="https://natethesage.github.io/acme-esxi/">Project page</a> ·
  <a href="https://github.com/NateTheSage/acme-esxi/releases">Releases</a> ·
  <a href="#installation">Install</a> ·
  <a href="#configuration">Configure</a> ·
  <a href="docs/troubleshooting.md">Troubleshooting</a>
</p>

<p align="center">
  <a href="https://github.com/NateTheSage/acme-esxi/actions/workflows/ci.yml"><img src="https://github.com/NateTheSage/acme-esxi/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
</p>

`acme-esxi` is a lightweight open-source solution to automatically obtain and renew Let's Encrypt or private ACME CA certificates on standalone VMware ESXi servers. Packaged as a _VIB archive_ or _Offline Bundle_, install/upgrade/removal is possible directly via the web UI or, alternatively, with just a few SSH commands. It began as [w2c/letsencrypt-esxi](https://github.com/w2c/letsencrypt-esxi), reworked for those of us who can't or won't expose our ESXi management interfaces to the Internet.

> **Status: pre-release.** [v0.9.0](https://github.com/NateTheSage/acme-esxi/releases/tag/v0.9.0) is the reworked version, published for testing. It passes the automated tests (an end-to-end suite against Pebble, BIND and acme-dns, and a check of the VIB against VMware's own tools), but **has not been tested on a real ESXi host yet**. 1.0.0 follows once it has. If you try it, please [report how it went](https://github.com/NateTheSage/acme-esxi/issues/new/choose), working or not. See [ROADMAP.md](ROADMAP.md) for known limitations and planned work.

Features:

- **Fully-automated**: Requesting and renewing certificates without user interaction
- **Renews when the CA says so**: A daily check follows the CA's suggested renewal window ([ARI, RFC 9773](https://www.rfc-editor.org/rfc/rfc9773)), falling back to "a third of the lifetime left". This keeps working as certificate lifetimes shrink.
- **Safe installs**: Every new certificate is checked before it is installed, and rolled back automatically if ESXi doesn't start serving it
- **Clean removal**: Uninstalling the VIB restores the certificate you had before
- **No inbound access needed**: DNS-01 validation through [acme-dns](https://github.com/joohoi/acme-dns), RFC 2136 dynamic DNS (BIND and friends) or your own hook script
- **Any ACME CA**: Let's Encrypt, ZeroSSL and other CAs that need External Account Binding, or a private CA such as [LabCA](https://github.com/hakwerk/labca) or step-ca. ACME profiles are supported too
- **Dry runs**: `renew.sh dry-run` gets a certificate from a staging CA and installs nothing

## Installation

Download `acme-esxi.vib` (or the offline bundle) and `SHA256SUMS` from the [releases](https://github.com/NateTheSage/acme-esxi/releases) and check the checksum (`sha256sum -c --ignore-missing SHA256SUMS`). With the GitHub CLI you can also check that the file was built by this repository's CI: `gh attestation verify acme-esxi.vib --repo NateTheSage/acme-esxi`. Copy the file to the host, then over SSH:

```bash
esxcli software acceptance set --level=CommunitySupported
```

```bash
esxcli software vib install -v /tmp/acme-esxi.vib
```

Configure it (see below), then run `/opt/acme-esxi/renew.sh selftest` and `/opt/acme-esxi/renew.sh renew`. To remove it:

```bash
esxcli software vib remove -n acme-esxi
```

## Security

acme-esxi runs as root on a locked-down appliance, so it keeps what it opens to the minimum and only for as long as a run takes.

- **Unsigned, community-supported VIB.** Installing it means lowering the host's acceptance level to `CommunitySupported`, which also allows other unsigned VIBs. With **UEFI Secure Boot** enabled, ESXi does not allow that level at all, so acme-esxi cannot be installed on such hosts. Check the download against `SHA256SUMS` before installing.
- **Nothing runs from writable locations.** Everything that executes is installed by the VIB under `/opt/acme-esxi`, so it keeps working with `execInstalledOnly` (on by default in ESXi 8). The DNS hook is run with `/bin/sh` for the same reason; it needs no execute bit.
- **Firewall.** The `httpClient` ruleset (outbound HTTP/HTTPS) is enabled at the start of a run and disabled again at the end if it was disabled before. If you enabled it yourself, it is left alone. RFC 2136 updates use ESXi's `dns` ruleset (port 53, enabled by default).
- **HTTP-01** opens nothing permanently. The `rhttpproxy` route for `/.well-known/acme-challenge/` is added for the validation only (`rhttpproxy` restarts to add and to remove it, a brief interruption of the host client), and the challenge server listens on `127.0.0.1`/`::1` only and answers nothing but `GET` for challenge tokens. DNS-01 needs no inbound path at all.
- **TLS.** The CA, ARI and acme-dns are reached over `https://` only (TLS 1.2+), verified against `SSL_CERT_FILE` and nothing else, so a private CA's bundle pins trust to that CA.
- **Secrets** (`EAB_HMAC_KEY`, `ACMEDNS_PASSWORD`, `RFC2136_TSIG_SECRET`) are passed to the ACME client in its environment, never on a command line, and are redacted from everything it logs, including error responses from servers. The config file must be root-owned and not group/world-writable. Keys are created with `umask 077`; ESXi's `castore.pem` is never touched.

## How validation works

The CA has to see proof that you control the host name. Pick one with `CHALLENGE`:

- **`http-01`** (default): the CA connects to the host on **port 80** at `http://<host-fqdn>/.well-known/acme-challenge/...`. Let's Encrypt therefore needs the host reachable from the Internet; a private ACME CA on your LAN only needs to reach the host.
- **`dns-01`**: acme-esxi publishes a TXT record at `_acme-challenge.<host-fqdn>` and the CA looks it up. **Nothing needs to reach the host**, so this is the way to use Let's Encrypt for a host that is not exposed to the Internet. You need a public DNS zone for the name and one of these ways to update it (`DNS_PROVIDER`):

| Provider | How it works | Credential on the host |
|----------|--------------|------------------------|
| `acme-dns` (recommended) | Register once with an [acme-dns](https://github.com/joohoi/acme-dns) server and add a CNAME from `_acme-challenge.<host-fqdn>` to the `fulldomain` it gives you. | Can change only that one TXT record. One registration covers up to two names. |
| `rfc2136` | Dynamic DNS update (RFC 2136) signed with a TSIG key (`hmac-sha256/384/512`). Works with BIND, Knot, PowerDNS and others; not Windows DNS, which only offers GSS-TSIG. | A TSIG key. Allow it to update only `_acme-challenge` TXT records (BIND: `update-policy { grant <key> name _acme-challenge.<host-fqdn>. TXT; };`). |
| `hook` | Runs `/bin/sh DNS_HOOK add\|del <fqdn> <value>` for any other provider. The script must exit 0 and return only once the record is visible to the CA. | Whatever your script uses. |

Secrets reach the ACME client through its environment only, never its command line, so they don't show up in `ps`.

## Commands

Run on the host (SSH) as `/opt/acme-esxi/renew.sh <command>`:

| Command | What it does |
|---------|--------------|
| `renew` | Renew if due. This is what the daily cron job and boot run. |
| `force-renew` | Renew now, whatever the expiry. |
| `status` | Show the certificate, whether it is due, the schedule and the last result. |
| `dry-run` | Get a certificate from a test CA (`DRY_RUN_DIRECTORY_URL`, by default Let's Encrypt staging when using Let's Encrypt) with the full configuration, and install nothing. |
| `selftest` | Check host name, tools, CA bundle, config and state directory, key type and EAB settings, that the ACME CA is reachable, and for DNS-01 that the provider answers (for RFC 2136, that the server accepts the TSIG key). Changes nothing (the firewall is opened for the check like for a run, and restored). |
| `revert` | Re-install the certificate that was active before the last install (run it again to swap back). |
| `uninstall` | Remove the cron job (and any proxy route left by an older version) and restore the pre-acme-esxi certificate. VIB removal runs this. |

Exit codes: `0` success or nothing to do, `1` failure, `2` usage error, `75` another run is in progress.

## Configuration

Settings are `KEY=value` lines in the first of these that exists:

1. the file named by `$ACME_ESXI_CONFIG`
2. `/etc/acme-esxi/renew.cfg`
3. `/vmfs/volumes/<datastore>/acme-esxi/renew.cfg`

**Recommended:** put the config on a datastore (option 3). The account key, certificate backups and last result are kept next to it (`STATE_DIR`). Datastores survive reboots and upgrades; whether `/etc/acme-esxi` does has not been verified yet on current ESXi releases. `selftest` and `status` warn when state is not on a datastore.

A commented example with every setting is installed as `/opt/acme-esxi/renew.cfg.example`.

The file is read as **data, not run as a shell script**. Values may be quoted with `"..."` or `'...'` and followed by a `# comment`; `$(...)`, backticks and `$VARIABLES` are kept as literal text. Unknown settings are ignored with a warning. Because the file can hold credentials, it must be owned by root and not group- or world-writable (`chmod 600`), or acme-esxi refuses to read it.

All settings are optional.

**CA and account**

| Setting | Default | Meaning |
|---------|---------|---------|
| `DIRECTORY_URL` | Let's Encrypt production | ACME directory URL. Use `https://acme-staging-v02.api.letsencrypt.org/directory` for testing. |
| `SSL_CERT_FILE` | bundled ISRG Root X1/X2 | CA bundle used to verify the ACME server's TLS certificate **and** to recognise certificates this tool installed. For a private CA, point it at a file containing that CA's root. It is also the trust store for an acme-dns server: add that server's root if it differs. |
| `CONTACT_EMAIL` | empty | Contact address registered with the CA account. |
| `ACME_PROFILE` | empty (CA default) | Certificate profile to request, if the CA offers profiles (Let's Encrypt: `classic`, `tlsserver`, `shortlived`). An unknown profile is an error that lists the offered ones. |
| `EAB_KID`, `EAB_HMAC_KEY` | empty | External Account Binding key id and HMAC key, for CAs that require it (ZeroSSL, some private CAs). Set both or neither. |
| `DRY_RUN_DIRECTORY_URL` | see `dry-run` | CA used by `dry-run`. |
| `ACCOUNTKEY` | `$STATE_DIR/account.key` | ACME account key. |

**Certificate**

| Setting | Default | Meaning |
|---------|---------|---------|
| `KEY_TYPE` | `rsa-2048` | `rsa-2048`, `rsa-3072`, `rsa-4096`, `ec-p256` or `ec-p384`. VMware documents only RSA keys for ESXi; EC keys are logged with a warning and are untested on real hosts. |
| `REUSE_KEY` | `false` | `true` keeps one private key (`$STATE_DIR/domain.key`) across renewals, e.g. for key pinning. |
| `EXTRA_SANS` | empty | More names for the certificate besides the host's FQDN, separated by spaces. |

**Validation**

| Setting | Default | Meaning |
|---------|---------|---------|
| `CHALLENGE` | `http-01` | `http-01` or `dns-01` (see above). |
| `DNS_PROVIDER` | empty | `acme-dns`, `rfc2136` or `hook`. |
| `DNS_PROPAGATION_SECONDS` | `0` | Extra wait after the records are published (for `rfc2136`, after the server shows them), for slow secondaries. |
| `ACMEDNS_URL`, `ACMEDNS_USERNAME`, `ACMEDNS_PASSWORD`, `ACMEDNS_SUBDOMAIN` | empty | acme-dns server and the registration's credentials. |
| `RFC2136_SERVER`, `RFC2136_PORT`, `RFC2136_PROTOCOL` | empty, `53`, `udp` | Primary server to send updates to (`udp` falls back to TCP for large answers; `tcp` always uses TCP). |
| `RFC2136_ZONE` | empty | Zone to update. Empty: found from the server's SOA answer. |
| `RFC2136_TSIG_NAME`, `RFC2136_TSIG_ALGORITHM`, `RFC2136_TSIG_SECRET` | empty, `hmac-sha256`, empty | TSIG key name, algorithm and base64 secret (as printed by `tsig-keygen`). |
| `DNS_HOOK` | empty | Path to the hook script. |

**Renewal and install**

| Setting | Default | Meaning |
|---------|---------|---------|
| `RENEW_DAYS` | empty | Empty: follow the CA's renewal window (ARI), or renew with a third of the lifetime left if the CA doesn't offer ARI. A number: renew when the certificate expires within that many days. |
| `REGENERATE_CERT` | `true` | If issuance fails **and** the installed certificate is expired or for another host name, install a fresh self-signed certificate. A still-valid certificate is never replaced by a self-signed one. |
| `VERIFY_SERVED_CERT` | `true` | After installing, check that port 443 serves the new certificate, and roll back if it doesn't within `VERIFY_TIMEOUT` seconds (default `120`). |
| `STATE_DIR` | directory of the config file, else `/etc/acme-esxi` | Where the account key (`account.key`), backups (`backup/`) and `last-result` are kept. |

When renewing its own certificate, acme-esxi tells the CA which certificate the new one replaces (ARI `replaces`), so the CA can exempt renewals from rate limits.

Logs go to syslog (`daemon` facility, tag `acme-esxi`).

**Upgrading from earlier builds:**
- Earlier builds overwrote `/etc/vmware/ssl/castore.pem` with the bundled Let's Encrypt roots. This version no longer touches `castore.pem`.
- The weekly cron job is replaced by a daily one at a random time.
- An account key left in `/opt/acme-esxi` is moved to the state directory.
- `RENEW_DAYS` no longer defaults to 30. Set it explicitly to keep a fixed renewal window.
- The config file is no longer run as a shell script. Plain `KEY=value` lines work as before; anything that relied on shell expansion (`$(...)`, `$OTHER_VAR`) now stays literal. The file must be owned by root and not group- or world-writable.
- New keys are RSA 2048 rather than RSA 4096 (set `KEY_TYPE=rsa-4096` to keep the old size).
- The HTTP-01 proxy route is no longer permanent, and the `httpClient` firewall ruleset is turned off again after each run if it was off before. A route left by an older version is removed on the next run.
- `DIRECTORY_URL` and `ACMEDNS_URL` must be `https://`. `SSL_CERT_FILE` is now the only trust store used for them (the system's CA store is not consulted).

## Supported versions

The 1.0 target is **ESXi 7.0 and 8.0, any update** (including the free 8.0 U3e edition). Releases are tested on 7.0 U3 and 8.0 U3; earlier updates of each ship the same BusyBox, OpenSSL and Python tooling, so they are expected to work, and reports either way are welcome. ESXi 6.x is end-of-life and not supported for 1.0; best-effort support for 6.5 and 6.7 is planned for later (see the roadmap). Releases before this rework were reported working on 6.5, 6.7 and 7.0; the reworked scripts have not been tested on real hardware yet.

Requirements on the host are what ESXi ships: BusyBox `sh`, `openssl` and Python 3.5 or later.

## Development

- `tests/e2e-pebble.sh` runs `renew.sh` end-to-end against [Pebble](https://github.com/letsencrypt/pebble) and a real BIND server on a mocked ESXi host (Linux, root; needs `bind9` and `bind9-dnsutils`). It covers HTTP-01 and DNS-01 (RFC 2136, acme-dns, hook) issuance, ARI-driven renewal and `replaces`, EAB, profiles, key options, extra names, dry runs, config parsing, rollback, revert, locking, upgrade from an old install and VIB removal.
- `python3 -m unittest discover -s tests` runs the unit tests for `acme_esxi_helper.py`, `acme_esxi_dns.py` and the VIB builder.

- `build/build.sh` builds the VIB and offline bundle with only Python (no Docker, no VMware tools); `sudo tests/check-vib.sh` checks the result against VMware's own vibtools. See [build/README.md](build/README.md).

All of these run in CI on every push.

## Troubleshooting

See [docs/troubleshooting.md](docs/troubleshooting.md). More guides: [DNS-01 setup](docs/dns-01.md) (acme-dns, RFC 2136, hook scripts) and [private ACME CAs](docs/private-ca.md). Report security issues as described in [SECURITY.md](SECURITY.md); changes are listed in [CHANGELOG.md](CHANGELOG.md), and [docs/releasing.md](docs/releasing.md) describes how releases are made.

## Credits

- Based on [w2c/letsencrypt-esxi](https://github.com/w2c/letsencrypt-esxi) by Johannes Feichtner (GPLv3).
- The ACME client is [acme-tiny](https://github.com/diafygi/acme-tiny) by Daniel Roesler (MIT; the license is in `acme_tiny.py`), extended for acme-esxi.

## License

    acme-esxi is free software;
    you can redistribute it and/or modify it under the terms of the
    GNU General Public License as published by the Free Software Foundation,
    either version 3 of the License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
