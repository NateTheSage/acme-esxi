*Originally a product of w2c/letsencrypt-esxi. Modified for those of us that are either unable or unwilling to expose our ESXi management interfaces to the Internet.*

# Let's Encrypt for VMware ESXi

`acme-esxi` is a lightweight open-source solution to automatically obtain and renew Let's Encrypt or private ACME CA certificates on standalone VMware ESXi servers. Packaged as a _VIB archive_ or _Offline Bundle_, install/upgrade/removal is possible directly via the web UI or, alternatively, with just a few SSH commands.

> **Status:** under active rework towards a 1.0 release. See [ROADMAP.md](ROADMAP.md) for known limitations and planned work.

Features:

- **Fully-automated**: Requesting and renewing certificates without user interaction
- **Renews when the CA says so**: A daily check follows the CA's suggested renewal window ([ARI, RFC 9773](https://www.rfc-editor.org/rfc/rfc9773)), falling back to "a third of the lifetime left". This keeps working as certificate lifetimes shrink.
- **Safe installs**: Every new certificate is checked before it is installed, and rolled back automatically if ESXi doesn't start serving it
- **Clean removal**: Uninstalling the VIB restores the certificate you had before
- **Can be used with any ACME CA**: [LabCA](https://github.com/hakwerk/labca) is a great example.

## How validation works (and what that means for "not exposed to the Internet")

Certificates are currently validated with the ACME **HTTP-01** challenge only: the CA connects to the ESXi host on **port 80** at `http://<host-fqdn>/.well-known/acme-challenge/...`.

- **Let's Encrypt** (or any public CA) therefore needs the host reachable from the Internet on port 80.
- **A private ACME CA on your LAN** (e.g. LabCA, step-ca) works without any Internet exposure, as long as the CA can reach the host.

DNS-01 validation, which removes the need for any inbound access, is planned (see the roadmap).

## Commands

Run on the host (SSH) as `/opt/acme-esxi/renew.sh <command>`:

| Command | What it does |
|---------|--------------|
| `renew` | Renew if due. This is what the daily cron job and boot run. |
| `force-renew` | Renew now, whatever the expiry. |
| `status` | Show the certificate, whether it is due, the schedule and the last result. |
| `selftest` | Check host name, tools, CA bundle, config and state directory, and that the ACME CA is reachable. |
| `revert` | Re-install the certificate that was active before the last install (run it again to swap back). |
| `uninstall` | Remove the cron job and proxy route and restore the pre-acme-esxi certificate. VIB removal runs this. |

Exit codes: `0` success or nothing to do, `1` failure, `2` usage error, `75` another run is in progress.

## Configuration

Settings are shell `KEY=value` lines in the first of these that exists:

1. the file named by `$ACME_ESXI_CONFIG`
2. `/etc/acme-esxi/renew.cfg`
3. `/vmfs/volumes/<datastore>/acme-esxi/renew.cfg`

**Recommended:** put the config on a datastore (option 3). The account key, certificate backups and last result are kept next to it (`STATE_DIR`). Datastores survive reboots and upgrades; whether `/etc/acme-esxi` does has not been verified yet on current ESXi releases. `selftest` and `status` warn when state is not on a datastore.

All settings are optional:

| Setting | Default | Meaning |
|---------|---------|---------|
| `DIRECTORY_URL` | Let's Encrypt production | ACME directory URL. Use `https://acme-staging-v02.api.letsencrypt.org/directory` for testing. |
| `SSL_CERT_FILE` | bundled ISRG Root X1/X2 | CA bundle used to verify the ACME server's TLS certificate **and** to recognise certificates this tool installed. For a private CA, point it at a file containing that CA's root. |
| `RENEW_DAYS` | empty | Empty: follow the CA's renewal window (ARI), or renew with a third of the lifetime left if the CA doesn't offer ARI. A number: renew when the certificate expires within that many days. |
| `REGENERATE_CERT` | `true` | If issuance fails **and** the installed certificate is expired or for another host name, install a fresh self-signed certificate. A still-valid certificate is never replaced by a self-signed one. |
| `VERIFY_SERVED_CERT` | `true` | After installing, check that port 443 serves the new certificate, and roll back if it doesn't within `VERIFY_TIMEOUT` seconds (default `120`). |
| `STATE_DIR` | directory of the config file, else `/etc/acme-esxi` | Where the account key (`account.key`), backups (`backup/`) and `last-result` are kept. |
| `ACCOUNTKEY` | `$STATE_DIR/account.key` | ACME account key. |

Logs go to syslog (`daemon` facility, tag `acme-esxi`).

**Upgrading from earlier builds:**
- Earlier builds overwrote `/etc/vmware/ssl/castore.pem` with the bundled Let's Encrypt roots. This version no longer touches `castore.pem`.
- The weekly cron job is replaced by a daily one at a random time.
- An account key left in `/opt/acme-esxi` is moved to the state directory.
- `RENEW_DAYS` no longer defaults to 30. Set it explicitly to keep a fixed renewal window.

## Supported versions

The 1.0 target is **ESXi 7.0 U3 and 8.0 U3** (including the free 8.0 U3e edition). ESXi 6.x is end-of-life and no longer supported. Releases before this rework were reported working on 6.5, 6.7 and 7.0; the reworked scripts have not been tested on real hardware yet.

Requirements on the host are what ESXi ships: BusyBox `sh`, `openssl` and Python 3.5 or later.

## Development

- `tests/e2e-pebble.sh` runs `renew.sh` end-to-end against [Pebble](https://github.com/letsencrypt/pebble) on a mocked ESXi host (Linux, root). It covers issuance, ARI-driven renewal, rollback, revert, locking, upgrade from an old install and VIB removal.
- `python3 -m unittest discover -s tests` runs the unit tests for `acme_esxi_helper.py`.

Both run in CI on every push.

## Troubleshooting

See the [Wiki](https://github.com/NateTheSage/acme-esxi/wiki) for possible pitfalls and solutions.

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
