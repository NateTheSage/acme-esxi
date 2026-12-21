#!/bin/bash
# shellcheck disable=SC2016 # stub bodies use $1/$* that must expand when the stub runs
#
# End-to-end test for renew.sh against Pebble (Let's Encrypt's ACME test server)
# on a mocked ESXi host.
#
# The ACME exchange and HTTP-01 validation are real. Only ESXi itself is mocked:
# esx.conf, /etc/vmware/ssl, rhttpproxy (a port-80 forwarder to :8120), esxcli,
# crond, logger, /sbin/generate-certificates and /etc/init.d. renew.sh runs
# under BusyBox ash, like ESXi's /bin/sh.
#
# Requirements: Linux, root, unshare, busybox, openssl, python3, curl,
#               pebble and pebble-challtestsrv on PATH, or in $PEBBLE_BIN:
#   go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest \
#              github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@latest
#
# Usage: sudo tests/e2e-pebble.sh
#
# Everything ESXi-specific is bind-mounted inside a private mount namespace,
# so the host's /etc and /usr/sbin are never modified.

set -u

REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)

if [ "${ACME_ESXI_IN_NS:-}" != 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "must run as root (uses a private mount namespace)"; exit 2; }
  for t in unshare busybox openssl python3 curl; do
    command -v "$t" > /dev/null || { echo "missing required tool: $t"; exit 2; }
  done
  export ACME_ESXI_IN_NS=1
  exec unshare -m "$0" "$@"
fi

BIN=${PEBBLE_BIN:-$(dirname "$(command -v pebble 2>/dev/null || echo /nonexistent/pebble)")}
[ -x "$BIN/pebble" ] && [ -x "$BIN/pebble-challtestsrv" ] || { echo "pebble/pebble-challtestsrv not found (set PEBBLE_BIN)"; exit 2; }

W=$(mktemp -d)
PIDS=""
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY

FAILURES=0
pass() { echo "  ok:   $*"; }
fail() { echo "  FAIL: $*"; FAILURES=$((FAILURES + 1)); }
check() { local desc=$1; shift; if "$@"; then pass "$desc"; else fail "$desc"; fi; }

# --- private mounts ------------------------------------------------------------
mkdir -p "$W"/{etc_vmware/ssl,etc_vmware/rhttpproxy,cron,initd,sbin_upper,sbin_work,stubs,opt,pebble,etc_acme}
mount --make-rprivate /
mkdir -p /etc/vmware /var/spool/cron/crontabs /etc/acme-esxi
mount --bind "$W/etc_vmware" /etc/vmware
mount --bind "$W/cron" /var/spool/cron/crontabs
mount --bind "$W/initd" /etc/init.d
mount --bind "$W/etc_acme" /etc/acme-esxi
mount -t overlay overlay -o "lowerdir=/usr/sbin,upperdir=$W/sbin_upper,workdir=$W/sbin_work" /usr/sbin
cp /etc/hosts "$W/hosts"; echo "127.0.0.1 esxi.lab.example" >> "$W/hosts"; mount --bind "$W/hosts" /etc/hosts

# --- ESXi stand-ins ------------------------------------------------------------
echo '/adv/Misc/HostName = "esxi.lab.example"' > /etc/vmware/esx.conf
touch /var/spool/cron/crontabs/root /etc/vmware/rhttpproxy/endpoints.conf
openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/vmware/ssl/rui.key -out /etc/vmware/ssl/rui.crt \
  -subj "/CN=esxi.lab.example" -addext subjectAltName=DNS:esxi.lab.example -days 3650 > /dev/null 2>&1
printf '#!/bin/sh\necho generate-certificates >> %s/calls.log\n' "$W" > /usr/sbin/generate-certificates
printf '#!/bin/sh\n[ -n "$1" ] && echo "rhttpproxy $1" >> %s/calls.log; true\n' "$W" > /etc/init.d/rhttpproxy
printf '#!/bin/sh\necho "esxcli $*" >> %s/calls.log\n' "$W" > "$W/stubs/esxcli"
printf '#!/bin/sh\ntrue\n' > "$W/stubs/crond"
printf '#!/bin/sh\nexec python3 "$@"\n' > "$W/stubs/python"
printf '#!/bin/sh\nshift 4; echo "$*" >> %s/syslog.log\n' "$W" > "$W/stubs/logger"
chmod +x /usr/sbin/generate-certificates /etc/init.d/rhttpproxy "$W"/stubs/*
export PATH="$W/stubs:$PATH"

# rhttpproxy stand-in: port 80 forwards to the challenge server on 8120
cat > "$W/fwd.py" << 'PY'
import http.server, urllib.request
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            r = urllib.request.urlopen("http://127.0.0.1:8120" + self.path); b = r.read(); self.send_response(r.status)
        except Exception as e:
            b = str(e).encode(); self.send_response(502)
        self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 80), H).serve_forever()
PY
python3 "$W/fwd.py" & PIDS="$PIDS $!"

# --- Pebble --------------------------------------------------------------------
P="$W/pebble"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$P/tlsroot.key" -out "$P/tlsroot.crt" -subj "/CN=e2e TLS Root" -days 2 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign > /dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -keyout "$P/tls.key" -out "$P/tls.csr" -subj "/CN=localhost" > /dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$P/tls.ext"
openssl x509 -req -in "$P/tls.csr" -CA "$P/tlsroot.crt" -CAkey "$P/tlsroot.key" -CAcreateserial \
  -out "$P/tls.crt" -days 2 -extfile "$P/tls.ext" > /dev/null 2>&1
cat > "$P/pebble.json" << JS
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000",
 "certificate":"$P/tls.crt","privateKey":"$P/tls.key","httpPort":8120,"tlsPort":5001,
 "ocspResponderURL":"","externalAccountBindingRequired":false}}
JS
"$BIN/pebble-challtestsrv" -defaultIPv4 127.0.0.1 -defaultIPv6 "" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" > "$P/challtestsrv.log" 2>&1 & PIDS="$PIDS $!"
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 "$BIN/pebble" -config "$P/pebble.json" -dnsserver 127.0.0.1:8053 \
  > "$P/pebble.log" 2>&1 & PIDS="$PIDS $!"
for _ in $(seq 100); do curl -sfk https://127.0.0.1:15000/roots/0 -o "$P/issuer_root.crt" && break; sleep 0.2; done
[ -s "$P/issuer_root.crt" ] || { echo "pebble did not start:"; cat "$P/pebble.log"; exit 2; }
cat "$P/tlsroot.crt" "$P/issuer_root.crt" > "$P/bundle.crt"

# --- install acme-esxi as the VIB would -----------------------------------------
cp "$REPO"/{renew.sh,acme_tiny.py,ca-certificates.crt} "$W/opt/"

RUI=/etc/vmware/ssl/rui.crt
cfg() { printf 'DIRECTORY_URL="https://localhost:14000/dir"\nSSL_CERT_FILE="%s"\n%s\n' "$P/bundle.crt" "$1" > /etc/acme-esxi/renew.cfg; }
run() {
  echo; echo "== $1"
  : > "$W/calls.log"; cp "$RUI" "$W/before.crt"
  busybox ash "$W/opt/renew.sh" > "$W/out.log" 2>&1; RC=$?
}
replaced() { ! cmp -s "$W/before.crt" "$RUI"; }
unchanged() { cmp -s "$W/before.crt" "$RUI"; }
chain_ok() { openssl verify -CAfile "$P/bundle.crt" -untrusted "$RUI" "$RUI" > /dev/null 2>&1; }
key_matches() { [ "$(openssl x509 -noout -pubkey -in "$RUI")" = "$(openssl pkey -pubout -in /etc/vmware/ssl/rui.key 2>/dev/null)" ]; }
called() { grep -q "$1" "$W/calls.log"; }
logged() { grep -q "$1" "$W/out.log"; }

cfg ""
run "fresh host with self-signed cert: issues and installs"
check "exit 0" [ "$RC" = 0 ]
check "rui.crt replaced" replaced
check "rui.crt chains to the CA" chain_ok
check "rui.key matches rui.crt" key_matches
check "SAN is the host FQDN" grep -q "DNS:esxi.lab.example" <(openssl x509 -in "$RUI" -noout -text)
check "cron entry added" grep -q "renew.sh" /var/spool/cron/crontabs/root
check "rhttpproxy endpoint added" grep -q "acme-challenge local 8120" /etc/vmware/rhttpproxy/endpoints.conf

run "cert still valid: no-op"
check "exit 0" [ "$RC" = 0 ]
check "rui.crt unchanged" unchanged
check "reports cert still valid" logged "Longer than 30 days"

cfg "RENEW_DAYS=100000"
run "cert inside renewal window: renews"
check "exit 0" [ "$RC" = 0 ]
check "rui.crt replaced" replaced
check "rui.crt chains to the CA" chain_ok
check "rui.key matches rui.crt" key_matches

printf 'SSL_CERT_FILE="%s"\nDIRECTORY_URL="https://localhost:14000/dir"\n' "$P/tlsroot.crt" > /etc/acme-esxi/renew.cfg
run "cert from a CA not in the bundle: treated as foreign"
check "logs foreign cert" logged "not issued by the configured ACME CA"

cfg 'RENEW_DAYS=100000
DIRECTORY_URL="https://localhost:14999/dir"
REGENERATE_CERT=false'
run "CA unreachable, REGENERATE_CERT=false: keeps cert"
check "exit 1" [ "$RC" = 1 ]
check "rui.crt unchanged" unchanged
check "no self-signed fallback" sh -c "! grep -q generate-certificates '$W/calls.log'"
check "error sent to syslog" grep -q "Keeping the existing certificate" "$W/syslog.log"

cfg 'RENEW_DAYS=100000
DIRECTORY_URL="https://localhost:14999/dir"'
run "CA unreachable, REGENERATE_CERT=true: self-signed fallback"
check "exit 1" [ "$RC" = 1 ]
check "generate-certificates called" called generate-certificates

echo
check "exactly one cron entry after all runs" [ "$(grep -c renew.sh /var/spool/cron/crontabs/root)" = 1 ]
check "exactly one rhttpproxy endpoint after all runs" [ "$(grep -c acme-challenge /etc/vmware/rhttpproxy/endpoints.conf)" = 1 ]

echo
if [ "$FAILURES" -gt 0 ]; then
  echo "$FAILURES check(s) failed. Last renew.sh output:"; cat "$W/out.log"
  exit 1
fi
echo "All checks passed."
