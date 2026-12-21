*Originally a product of w2c/letsencrypt-esxi. Modified for those of us that are either unable or unwilling to expose our ESXi management interfaces to the Internet.*

# Let's Encrypt for VMware ESXi

`acme-esxi` is a lightweight open-source solution to automatically obtain and renew Let's Encrypt or private ACME CA certificates on standalone VMware ESXi servers. Packaged as a _VIB archive_ or _Offline Bundle_, install/upgrade/removal is possible directly via the web UI or, alternatively, with just a few SSH commands.

> **Status:** under active rework towards a 1.0 release. See [ROADMAP.md](ROADMAP.md) for known limitations and planned work.

Features:

- **Fully-automated**: Requesting and renewing certificates without user interaction
- **Auto-renewal**: A cronjob runs once a week to check if a certificate is due for renewal
- **Configurable**: Customizable parameters for renewal interval, ACME directory, CA bundle, etc
- **Can be used with any ACME CA**: [LabCA](https://github.com/hakwerk/labca) is a great example.

## How validation works (and what that means for "not exposed to the Internet")

Certificates are currently validated with the ACME **HTTP-01** challenge only: the CA connects to the ESXi host on **port 80** at `http://<host-fqdn>/.well-known/acme-challenge/...`.

- **Let's Encrypt** (or any public CA) therefore needs the host reachable from the Internet on port 80.
- **A private ACME CA on your LAN** (e.g. LabCA, step-ca) works without any Internet exposure, as long as the CA can reach the host.

DNS-01 validation, which removes the need for any inbound access, is planned (see the roadmap).

## Configuration

Settings are read from `/etc/acme-esxi/renew.cfg` (shell `KEY=value` lines). All are optional:

| Setting | Default | Meaning |
|---------|---------|---------|
| `DIRECTORY_URL` | Let's Encrypt production | ACME directory URL. Use `https://acme-staging-v02.api.letsencrypt.org/directory` for testing. |
| `SSL_CERT_FILE` | bundled ISRG Root X1/X2 | CA bundle used to verify the ACME server's TLS certificate **and** to recognise certificates this tool installed. For a private CA, point it at a file containing that CA's root. |
| `RENEW_DAYS` | `30` | Renew when the certificate expires within this many days. |
| `REGENERATE_CERT` | `true` | If issuance fails, fall back to a fresh self-signed certificate. Set to `false` to keep the existing certificate instead. |

Logs go to syslog (`daemon` facility). The script exits non-zero when issuance fails.

**Persistence caveat:** whether `/etc/acme-esxi/renew.cfg` and the ACME account key survive a reboot has not yet been verified on current ESXi releases (tracked in the roadmap).

**Upgrading from earlier builds:** previous versions overwrote `/etc/vmware/ssl/castore.pem` with the bundled Let's Encrypt roots. This version no longer touches `castore.pem`.

## Supported versions

Originally reported working on ESXi 6.5, 6.7 and 7.0. ESXi 6.x is end-of-life; the 1.0 target is ESXi 7.0 U3 and 8.0 U3, which still need to be re-tested.

## Development

`tests/e2e-pebble.sh` runs `renew.sh` end-to-end against [Pebble](https://github.com/letsencrypt/pebble) on a mocked ESXi filesystem (Linux, root). It runs in CI on every push.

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
