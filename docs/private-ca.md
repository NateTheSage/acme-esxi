# Using a private ACME CA

Any CA that speaks ACME (RFC 8555) works: [step-ca](https://smallstep.com/docs/step-ca/), [LabCA](https://github.com/hakwerk/labca), Boulder, or a commercial CA. Two settings matter:

```
DIRECTORY_URL=https://ca.lab.example.com/acme/acme/directory
SSL_CERT_FILE=/vmfs/volumes/datastore1/acme-esxi/lab-root.pem
```

- `DIRECTORY_URL` must be `https://`.
- `SSL_CERT_FILE` is the **only** trust store acme-esxi uses. It is used to verify the CA's TLS certificate, to recognise certificates acme-esxi installed (their chain must verify against it), and for an acme-dns server if you use one. Put your CA's root certificate there, plus the root of anything else acme-esxi talks to over TLS if that is different. The default is the bundled ISRG roots (Let's Encrypt).

ESXi's own trust store (`/etc/vmware/ssl/castore.pem`) is never changed. Browsers and other clients that connect to the host client need your root installed separately.

## Validation

- **HTTP-01** works when the CA can reach the host on port 80, as is usual on a LAN. Nothing has to be reachable from the Internet.
- **DNS-01** works if the CA can query a DNS server you can update; see [dns-01.md](dns-01.md).

## External Account Binding

Some CAs only accept accounts tied to an existing customer account (ZeroSSL, many commercial CAs, step-ca with `--require-eab`). The CA gives you a key id and an HMAC key:

```
EAB_KID=kid-1
EAB_HMAC_KEY=zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W
```

Set both or neither; `selftest` checks. The HMAC key may be base64 or base64url. It is used only when the account is first registered. If the CA requires EAB and it isn't set, the error says so.

## step-ca example

```bash
step ca provisioner add acme --type ACME
```

```bash
step ca root > lab-root.pem
```

```
DIRECTORY_URL=https://ca.lab.example.com/acme/acme/directory
SSL_CERT_FILE=/vmfs/volumes/datastore1/acme-esxi/lab-root.pem
```

step-ca issues short-lived certificates by default (24 hours). acme-esxi renews when the CA's renewal window says so (ARI), or else with a third of the lifetime left. The daily check is too slow for a 24-hour certificate, so raise the provisioner's default duration to at least a few days (for example with `--x509-default-dur 720h` on the ACME provisioner).

## Testing

`renew.sh dry-run` uses `DIRECTORY_URL` itself when it isn't Let's Encrypt, or `DRY_RUN_DIRECTORY_URL` if set. It gets a certificate and installs nothing.
