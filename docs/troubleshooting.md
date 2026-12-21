# Troubleshooting

Start with these two. Neither changes anything on the host:

```bash
/opt/acme-esxi/renew.sh selftest
```

```bash
/opt/acme-esxi/renew.sh status
```

Everything acme-esxi does is logged to syslog with the tag `acme-esxi`. On the host:

```bash
grep acme-esxi /var/log/syslog.log | tail -50
```

The outcome of the last run is in `last-result`, in the state directory (next to `renew.cfg`).

## The host client still shows the old certificate

- `ESXi is not serving the new certificate after 120s; rolling back.`: the certificate was installed, but port 443 kept serving the old one, so acme-esxi restored the old one. Restart the management agents (`/etc/init.d/hostd restart` and `/etc/init.d/rhttpproxy restart`) and try `renew.sh force-renew`. If this keeps happening, please open an issue with your ESXi version. Setting `VERIFY_SERVED_CERT=false` skips the check, but then a broken install is not rolled back.
- Your browser may be showing a cached connection. Reload, or open the host client in a private window.

## Renewal fails

| Message | Meaning and fix |
|---------|-----------------|
| `Hostname '…' is not an FQDN.` | The host's name has no domain. Set one (DCUI or `esxcli system hostname set --fqdn=esxi01.lab.example.com`). |
| `ACME directory …: …` in `selftest` | The CA is unreachable. Check `DIRECTORY_URL`, DNS and outbound HTTPS. A TLS error means the CA's certificate doesn't chain to a root in `SSL_CERT_FILE` (see [private-ca.md](private-ca.md)). |
| `refusing to use http://…` | `DIRECTORY_URL` and `ACMEDNS_URL` must be `https://`. |
| `The CA requires External Account Binding: set EAB_KID and EAB_HMAC_KEY` | The CA only accepts accounts bound to a customer account; see [private-ca.md](private-ca.md). |
| `The CA does not offer profile '…'. Offered: …` | Fix `ACME_PROFILE`, or leave it empty for the CA's default. |
| `Wrote file to …, but couldn't download http://…` | HTTP-01: the host can't reach its own challenge URL through port 80. Check that the name resolves to this host and that nothing in front of it blocks port 80. |
| `Challenge did not pass for …` | The CA couldn't verify. For HTTP-01, the CA must reach `http://<host-fqdn>/` on port 80. For DNS-01, check the record from outside: `dig TXT _acme-challenge.<host-fqdn>`. |
| `Validation failed: certificate chain does not verify against …` | The CA issued a certificate that doesn't chain to `SSL_CERT_FILE`. Add the CA's root to that file. Nothing was installed. |
| `Another acme-esxi run (pid …) is in progress.` (exit 75) | Wait for it. A lock left by a process that no longer exists is removed automatically. |
| `refusing to read …: it is group- or world-writable` | `chmod 600 renew.cfg` (and make it owned by root). |

## DNS-01

| Message | Meaning and fix |
|---------|-----------------|
| `… BADSIG …` / `… BADKEY …` | RFC 2136: wrong `RFC2136_TSIG_SECRET` or `RFC2136_TSIG_NAME`, or the host's clock is off by more than 5 minutes (TSIG checks the time; check NTP). |
| `NOTAUTH` / `REFUSED` / `NOTZONE` | The server won't let this key update that name. Check the `update-policy`, or set `RFC2136_ZONE` if zone detection picked the wrong zone. |
| `could not determine the zone for …; set RFC2136_ZONE` | The server didn't return an SOA for the name. Set `RFC2136_ZONE`. |
| `TXT record for … not visible on … after 120s` | The server accepted the update but doesn't serve it. Check that `RFC2136_SERVER` is the primary for the zone. |
| `no answer from …:53 over udp` | Firewall or wrong address. `RFC2136_PORT` other than 53 needs a custom ESXi firewall rule. |
| `acme-dns update failed: 401 …` | Wrong `ACMEDNS_USERNAME`, `ACMEDNS_PASSWORD` or `ACMEDNS_SUBDOMAIN`. |
| `acme-dns holds at most two TXT values …` | One acme-dns registration covers two names. Use fewer `EXTRA_SANS`. |
| `DNS hook … failed with exit code …` | Your hook script failed. Run it by hand: `/bin/sh hook.sh add _acme-challenge.<host-fqdn> test`. |

The CA can also fail validation if it queries a secondary that hasn't caught up yet. Set `DNS_PROPAGATION_SECONDS`.

## Undoing things

- `renew.sh revert` swaps back to the certificate that was active before the last install (run it again to swap forward).
- `esxcli software vib remove -n acme-esxi` removes the cron job and restores the certificate you had before acme-esxi. The account key and backups are kept in the state directory.
- If the host client is unreachable after an install (for example with an EC key), log in over SSH or the DCUI and run `renew.sh revert`, or `/sbin/generate-certificates` followed by `/etc/init.d/hostd restart` and `/etc/init.d/rhttpproxy restart` for a fresh self-signed certificate.
