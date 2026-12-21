# DNS-01 validation

With `CHALLENGE=dns-01`, acme-esxi proves control of the host name by publishing a TXT record at `_acme-challenge.<host-fqdn>`. The CA looks it up in public DNS, so **nothing has to reach the ESXi host**. This is the way to get Let's Encrypt certificates for a host that isn't exposed to the Internet.

You need a DNS zone the CA can query for the host's name (for Let's Encrypt, a public zone), and one way of updating it. Pick a provider below, put its settings in `renew.cfg`, then run:

```bash
/opt/acme-esxi/renew.sh selftest
```

```bash
/opt/acme-esxi/renew.sh dry-run
```

`selftest` checks the provider without changing DNS. `dry-run` gets a real certificate from a test CA (Let's Encrypt staging by default) and installs nothing.

## acme-dns (recommended)

[acme-dns](https://github.com/joohoi/acme-dns) is a small DNS server that only serves ACME TXT records. The host gets credentials that can change **one TXT record and nothing else**, so a compromised host can't touch the rest of your zone.

1. Use a public acme-dns instance or run your own. Register once, from any machine:

   ```bash
   curl -s -X POST https://auth.acme-dns.io/register
   ```

   The answer holds `username`, `password`, `subdomain` and `fulldomain`.
2. In your real zone, add a CNAME from the challenge name to the `fulldomain`:

   ```
   _acme-challenge.esxi01.lab.example.com.  CNAME  d420c923-bbd7-4056-ab64-c3ca54c9b3cf.auth.acme-dns.io.
   ```
3. Configure acme-esxi:

   ```
   CHALLENGE=dns-01
   DNS_PROVIDER=acme-dns
   ACMEDNS_URL=https://auth.acme-dns.io
   ACMEDNS_USERNAME=...
   ACMEDNS_PASSWORD=...
   ACMEDNS_SUBDOMAIN=d420c923-bbd7-4056-ab64-c3ca54c9b3cf
   ```

One registration holds two TXT values at a time, so it covers the host name plus one `EXTRA_SANS` name. `ACMEDNS_URL` must be `https://`, and its certificate must chain to a root in `SSL_CERT_FILE`. The bundled ISRG roots cover acme-dns servers with Let's Encrypt certificates.

## RFC 2136 (BIND, Knot, PowerDNS, ...)

acme-esxi sends a dynamic DNS update signed with a TSIG key (`hmac-sha256`, `hmac-sha384` or `hmac-sha512`) to your primary server. It waits until that server answers with the new record, then removes it after validation. Windows DNS is not supported: it only offers GSS-TSIG.

Example for BIND. Create a key:

```bash
tsig-keygen -a hmac-sha256 acme-esxi01
```

Then, in `named.conf`, allow that key to change only the challenge TXT record:

```
key "acme-esxi01" { algorithm hmac-sha256; secret "base64-secret-from-tsig-keygen"; };

zone "lab.example.com" {
    type primary;
    file "lab.example.com.zone";
    update-policy {
        grant acme-esxi01 name _acme-challenge.esxi01.lab.example.com. TXT;
    };
};
```

```
CHALLENGE=dns-01
DNS_PROVIDER=rfc2136
RFC2136_SERVER=192.0.2.53
RFC2136_TSIG_NAME=acme-esxi01
RFC2136_TSIG_SECRET=base64-secret-from-tsig-keygen
```

Optional settings:
- `RFC2136_ZONE`: by default the zone is found from the server's SOA answer.
- `RFC2136_PORT`: default `53`.
- `RFC2136_PROTOCOL`: `udp` (default, falls back to TCP for large answers) or `tcp`.
- `RFC2136_TSIG_ALGORITHM`: default `hmac-sha256`.

`selftest` sends a TSIG-signed query, so a wrong key name or secret shows up as `BADKEY` or `BADSIG` before the first renewal. ESXi's firewall allows outbound DNS on port 53 only (the `dns` ruleset). Another port needs a custom firewall rule.

If the zone has secondaries, the CA may ask one that hasn't caught up yet. Set `DNS_PROPAGATION_SECONDS` to wait longer after the primary has the record.

## Hook script

For any other DNS provider, `DNS_HOOK` names a shell script that acme-esxi runs as:

```
/bin/sh <DNS_HOOK> add <fqdn> <value>
/bin/sh <DNS_HOOK> del <fqdn> <value>
```

`<fqdn>` is `_acme-challenge.<name>` and `<value>` is the TXT record's text. The script must exit 0 on success, and on `add` return only once the record is visible to the CA (wait, or poll your provider). It runs with `/bin/sh`, so it needs no execute bit and still runs on ESXi 8 with `execInstalledOnly`. Keep it, and any credential it reads, on a datastore with mode 600, next to `renew.cfg`.

ESXi has BusyBox `sh`, `wget` and Python 3, but no `curl` or `nsupdate`. A sketch for a provider with an HTTP API, using Python for the request:

```sh
#!/bin/sh
# dns-hook.sh: add|del <fqdn> <value>. The API token is in a file next to this script.
TOKEN=$(cat "$(dirname "$0")/dns-api-token") || exit 1
export TOKEN
exec python - "$@" << 'PY'
import json, os, sys, time, urllib.request
action, fqdn, value = sys.argv[1:4]
api = "https://dns.example.net/api/v1/records"     # your provider's API
req = urllib.request.Request(api, method="POST" if action == "add" else "DELETE",
                             data=json.dumps({"type": "TXT", "name": fqdn, "content": value}).encode(),
                             headers={"Authorization": "Bearer " + os.environ["TOKEN"],
                                      "Content-Type": "application/json"})
urllib.request.urlopen(req, timeout=30).read()
if action == "add":
    time.sleep(60)  # or poll until the record is visible
PY
```

Remember that outbound HTTPS from ESXi needs the `httpClient` firewall ruleset. acme-esxi opens it for the run, so a hook called by acme-esxi can use it.
