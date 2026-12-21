#!/bin/bash
# shellcheck disable=SC2016 # stub bodies use $1/$* that must expand when the stub runs
#
# End-to-end test for renew.sh against Pebble (Let's Encrypt's ACME test server)
# on a mocked ESXi host.
#
# Real: the ACME exchange, HTTP-01 validation, ACME Renewal Information (ARI),
# and a TLS server on 127.0.0.1:443 serving rui.crt (so the "is ESXi serving
# the new certificate?" check and rollback are exercised for real).
# Mocked: esx.conf, /etc/vmware/ssl, rhttpproxy (port-80 forwarder to :8120,
# plus an ssl_reset that reloads the :443 server), esxcli, crond, logger,
# /sbin/generate-certificates and /etc/init.d. renew.sh runs under BusyBox ash,
# like ESXi's /bin/sh, installed at /opt/acme-esxi as the VIB does.
#
# Requirements: Linux, root, unshare, busybox, openssl, python3, curl,
#               pebble and pebble-challtestsrv on PATH, or in $PEBBLE_BIN:
#   go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest \
#              github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@latest
#
# Usage: sudo tests/e2e-pebble.sh
#
# Everything ESXi-specific is mounted inside a private mount namespace, so the
# host's /etc, /opt, /run and /usr/sbin are never modified.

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
cleanup() {
  [ -f "$W/s_server.pid" ] && kill "$(cat "$W/s_server.pid")" 2>/dev/null
  for p in $PIDS; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  rm -rf "$W"
}
trap cleanup EXIT
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY

FAILURES=0
pass() { echo "  ok:   $*"; }
fail() { echo "  FAIL: $*"; FAILURES=$((FAILURES + 1)); }
check() { local desc=$1; shift; if "$@"; then pass "$desc"; else fail "$desc"; fi; }

# --- private mounts ------------------------------------------------------------
mkdir -p "$W"/{etc_vmware/ssl,etc_vmware/rhttpproxy,cron,initd,run,stubs,pebble,etc_acme,datastore}
for d in usr_sbin opt; do mkdir -p "$W/$d.upper" "$W/$d.work"; done
mount --make-rprivate /
mkdir -p /etc/vmware /var/spool/cron/crontabs /etc/acme-esxi
mount --bind "$W/etc_vmware" /etc/vmware
mount --bind "$W/cron" /var/spool/cron/crontabs
mount --bind "$W/initd" /etc/init.d
mount --bind "$W/etc_acme" /etc/acme-esxi
mount --bind "$W/run" /run
mount -t overlay overlay -o "lowerdir=/usr/sbin,upperdir=$W/usr_sbin.upper,workdir=$W/usr_sbin.work" /usr/sbin
mount -t overlay overlay -o "lowerdir=/opt,upperdir=$W/opt.upper,workdir=$W/opt.work" /opt
cp /etc/hosts "$W/hosts"; echo "127.0.0.1 esxi.lab.example" >> "$W/hosts"; mount --bind "$W/hosts" /etc/hosts

# --- ESXi stand-ins ------------------------------------------------------------
RUI=/etc/vmware/ssl/rui.crt
RUIKEY=/etc/vmware/ssl/rui.key
set_hostname() { echo "/adv/Misc/HostName = \"$1\"" > /etc/vmware/esx.conf; }
set_hostname esxi.lab.example
touch /var/spool/cron/crontabs/root /etc/vmware/rhttpproxy/endpoints.conf
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$RUIKEY" -out "$RUI" \
  -subj "/CN=esxi.lab.example" -addext subjectAltName=DNS:esxi.lab.example -days 3650 > /dev/null 2>&1
cp "$RUI" "$W/initial.crt"

printf '#!/bin/sh\necho generate-certificates >> %s/calls.log\n' "$W" > /usr/sbin/generate-certificates
# rhttpproxy: "restart" is logged; "ssl_reset" (re)starts a TLS server on :443
# serving rui.crt, unless $W/break-reload exists (simulates ESXi not reloading).
cat > /etc/init.d/rhttpproxy << EOF
#!/bin/sh
W=$W
case "\$1" in
  restart) echo "rhttpproxy restart" >> \$W/calls.log ;;
  ssl_reset)
    echo "rhttpproxy ssl_reset" >> \$W/calls.log
    [ -e \$W/break-reload ] && exit 0
    [ -f \$W/s_server.pid ] && kill "\$(cat \$W/s_server.pid)" 2>/dev/null && sleep 0.3
    openssl s_server -accept 127.0.0.1:443 -cert $RUI -key $RUIKEY -www -quiet > /dev/null 2>&1 &
    echo \$! > \$W/s_server.pid
    sleep 0.5 ;;
esac
EOF
# A service that must never be run without arguments.
printf '#!/bin/sh\necho "decoy executed with: [$*]" >> %s/calls.log\n' "$W" > /etc/init.d/zz-decoy
printf '#!/bin/sh\necho "esxcli $*" >> %s/calls.log\n' "$W" > "$W/stubs/esxcli"
printf '#!/bin/sh\ntrue\n' > "$W/stubs/crond"
printf '#!/bin/sh\nexec python3 "$@"\n' > "$W/stubs/python"
printf '#!/bin/sh\nshift 4; echo "$*" >> %s/syslog.log\n' "$W" > "$W/stubs/logger"
chmod +x /usr/sbin/generate-certificates /etc/init.d/* "$W"/stubs/*
export PATH="$W/stubs:$PATH"
/etc/init.d/rhttpproxy ssl_reset

# rhttpproxy stand-in for the challenge route: port 80 forwards to 8120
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

# Make Pebble's ARI say "renew now" for the given certificate.
ari_renew_now() {
  python3 - "$1" << 'PY' | curl -sSfk -X POST --data-binary @- https://127.0.0.1:15000/set-renewal-info/ > /dev/null || fail "could not set ARI window in Pebble"
import json, sys, time
leaf = open(sys.argv[1]).read().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
ts = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
now = time.time()
print(json.dumps({"Certificate": leaf, "ARIResponse": json.dumps(
    {"suggestedWindow": {"start": ts(now - 7200), "end": ts(now - 3600)}})}))
PY
}

# --- install acme-esxi as the VIB would ------------------------------------------
mkdir -p /opt/acme-esxi
cp "$REPO"/{renew.sh,acme_tiny.py,acme_esxi_helper.py,ca-certificates.crt} /opt/acme-esxi/
cp "$REPO/acme-esxi" /etc/init.d/acme-esxi
chmod +x /etc/init.d/acme-esxi
# An existing install from an older version: weekly cron job and account key in /opt.
echo "0    0    *   *   0   /bin/sh /opt/acme-esxi/renew.sh" >> /var/spool/cron/crontabs/root
openssl genrsa -out /opt/acme-esxi/esxi_account.key 2048 2> /dev/null

cfg() {
  printf 'DIRECTORY_URL="https://localhost:14000/dir"\nSSL_CERT_FILE="%s"\nVERIFY_TIMEOUT=4\n%s\n' \
    "$P/bundle.crt" "${1:-}" > /etc/acme-esxi/renew.cfg
  chmod 600 /etc/acme-esxi/renew.cfg
}
run() {
  local desc=$1; shift
  echo; echo "== $desc"
  : > "$W/calls.log"; cp "$RUI" "$W/before.crt"
  busybox ash /opt/acme-esxi/renew.sh "$@" > "$W/out.log" 2>&1; RC=$?
}
replaced() { ! cmp -s "$W/before.crt" "$RUI"; }
unchanged() { cmp -s "$W/before.crt" "$RUI"; }
same_as() { cmp -s "$1" "$RUI"; }
chain_ok() { openssl verify -CAfile "$P/bundle.crt" -untrusted "$RUI" "$RUI" > /dev/null 2>&1; }
key_matches() { [ "$(openssl x509 -noout -pubkey -in "$RUI")" = "$(openssl pkey -pubout -in "$RUIKEY" 2>/dev/null)" ]; }
served_matches() {
  [ "$(echo | openssl s_client -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null)" = \
    "$(openssl x509 -noout -fingerprint -sha256 -in "$RUI")" ]
}
called() { grep -q "$1" "$W/calls.log"; }
not_called() { ! grep -q "$1" "$W/calls.log"; }
logged() { grep -q "$1" "$W/out.log"; }
cron_entries() { grep -c "/opt/acme-esxi/" /var/spool/cron/crontabs/root; }
show_output_on_failure() {
  if [ "$FAILURES" -gt "$1" ]; then grep -v '^[.+]*$' "$W/out.log" | tail -15 | sed 's/^/      | /'; fi
}

# --- scenarios -------------------------------------------------------------------
cfg
before=$FAILURES
run "upgrade from an old install, self-signed cert: issues and installs"
check "exit 0" [ "$RC" = 0 ]
check "rui.crt replaced, chains to the CA" eval 'replaced && chain_ok'
check "rui.key matches rui.crt" key_matches
check "port 443 serves the new certificate" served_matches
check "original self-signed cert backed up" cmp -s "$W/initial.crt" /etc/acme-esxi/backup/original.crt
check "account key migrated to the state dir" cmp -s /opt/acme-esxi/esxi_account.key /etc/acme-esxi/account.key
check "account key is mode 600" [ "$(stat -c %a /etc/acme-esxi/account.key)" = 600 ]
check "old weekly cron job replaced by one daily job" eval '[ "$(cron_entries)" = 1 ] && grep -Eq "^[0-9]+ [0-9]+ \* \* \* /bin/sh /opt/acme-esxi/renew.sh renew$" /var/spool/cron/crontabs/root'
check "rhttpproxy endpoint added" grep -q "acme-challenge local 8120" /etc/vmware/rhttpproxy/endpoints.conf
check "only init scripts that declare ssl_reset are called" eval 'called "rhttpproxy ssl_reset" && not_called decoy'
check "no work files left in /tmp" eval '! ls -d /tmp/acme-esxi.* > /dev/null 2>&1'
check "lock released" [ ! -e /run/acme-esxi.lock ]
check "last result recorded" grep -q "ok: certificate renewed" /etc/acme-esxi/last-result
show_output_on_failure "$before"
cp "$RUI" "$W/cert1.crt"

before=$FAILURES
run "next daily run: ARI says not yet"
check "exit 0" [ "$RC" = 0 ]
check "rui.crt unchanged" unchanged
check "decision came from ARI" logged "Not renewing: CA suggests renewing between .* (ARI)"
show_output_on_failure "$before"

before=$FAILURES
ari_renew_now "$RUI"
run "CA moves the ARI window to now: renews"
check "exit 0" [ "$RC" = 0 ]
check "logged ARI reason" logged "Renewing: inside the CA's suggested renewal window"
check "rui.crt replaced, served" eval 'replaced && served_matches'
check "previous backup is the earlier cert" cmp -s "$W/cert1.crt" /etc/acme-esxi/backup/previous.crt
check "original backup untouched" cmp -s "$W/initial.crt" /etc/acme-esxi/backup/original.crt
show_output_on_failure "$before"
cp "$RUI" "$W/cert2.crt"

before=$FAILURES
cfg "RENEW_DAYS=100000"
run "RENEW_DAYS overrides ARI: renews"
check "exit 0, replaced" eval '[ "$RC" = 0 ] && replaced'
check "logged RENEW_DAYS reason" logged "within RENEW_DAYS=100000"
show_output_on_failure "$before"
cfg

before=$FAILURES
run "revert: back to the previous certificate" revert
check "exit 0" [ "$RC" = 0 ]
check "rui.crt is the previous cert, served" eval 'same_as "$W/cert2.crt" && served_matches'
check "rui.key matches rui.crt" key_matches
show_output_on_failure "$before"

before=$FAILURES
touch "$W/break-reload"
run "ESXi does not pick up the new cert: rolls back" force-renew
rm -f "$W/break-reload"
check "exit 1" [ "$RC" = 1 ]
check "rolled back to the cert that was serving" eval 'unchanged && key_matches && served_matches'
check "logged rollback" logged "rolling back"
check "no self-signed fallback (cert is fine)" not_called generate-certificates
show_output_on_failure "$before"

before=$FAILURES
mkdir /run/acme-esxi.lock; sleep 300 & LOCK_PID=$!; echo "$LOCK_PID" > /run/acme-esxi.lock/pid
run "another run holds the lock: refuses" force-renew
check "exit 75" [ "$RC" = 75 ]
check "rui.crt unchanged" unchanged
check "lock left alone" [ -e /run/acme-esxi.lock ]
kill "$LOCK_PID"; wait "$LOCK_PID" 2>/dev/null
run "lock left by a dead process: recovers"
check "exit 0" [ "$RC" = 0 ]
check "logged stale lock" logged "Removing stale lock"
show_output_on_failure "$before"

before=$FAILURES
cfg 'DIRECTORY_URL="https://localhost:14999/dir"'
run "CA unreachable, valid cert: keeps it" force-renew
check "exit 1" [ "$RC" = 1 ]
check "rui.crt unchanged" unchanged
check "no self-signed fallback" not_called generate-certificates
check "error sent to syslog" grep -q "Keeping the existing certificate" "$W/syslog.log"
check "last result says failed" grep -q "failed" /etc/acme-esxi/last-result
set_hostname esxi2.lab.example
run "CA unreachable, cert for another host name: self-signed fallback"
check "exit 1" [ "$RC" = 1 ]
check "generate-certificates called" called generate-certificates
set_hostname esxi.lab.example
show_output_on_failure "$before"

before=$FAILURES
cfg 'REGENERATE_CERT=false
DIRECTORY_URL="https://localhost:14999/dir"'
set_hostname esxi2.lab.example
run "CA unreachable, wrong host name, REGENERATE_CERT=false: keeps cert"
check "exit 1, unchanged, no fallback" eval '[ "$RC" = 1 ] && unchanged && not_called generate-certificates'
set_hostname esxi.lab.example
show_output_on_failure "$before"

before=$FAILURES
cfg
run "status" status
check "exit 0" [ "$RC" = 0 ]
check "shows config, state dir, CA and ARI decision" eval 'logged "Config file:     /etc/acme-esxi/renew.cfg" && logged "State directory: /etc/acme-esxi (not on a datastore" && logged "Issued by CA:    yes" && logged "Next action:     wait: CA suggests"'
check "shows schedule and last result" eval 'logged "Schedule:        [0-9]* [0-9]* \* \* \*" && logged "Last result:     20"'
show_output_on_failure "$before"
before=$FAILURES
run "selftest passes" selftest
check "exit 0, no FAIL" eval '[ "$RC" = 0 ] && ! logged "^FAIL"'
check "warns that /etc may not persist" logged "^WARN  state directory /etc/acme-esxi may not survive"
show_output_on_failure "$before"
before=$FAILURES
cfg 'DIRECTORY_URL="https://localhost:14999/dir"'
run "selftest with the CA unreachable fails" selftest
check "exit 1 with FAIL line" eval '[ "$RC" = 1 ] && logged "^FAIL  ACME directory"'
show_output_on_failure "$before"

before=$FAILURES
mkdir -p "$W/datastore/acme-esxi"
cfg
cp /etc/acme-esxi/renew.cfg "$W/datastore/acme-esxi/renew.cfg"
ACME_ESXI_CONFIG="$W/datastore/acme-esxi/renew.cfg" run "config elsewhere: state lives next to it" status
check "state dir follows the config file" logged "State directory: $W/datastore/acme-esxi"
show_output_on_failure "$before"

before=$FAILURES
echo; echo "== VIB removal (init script 'remove')"
: > "$W/calls.log"
/etc/init.d/acme-esxi remove > "$W/out.log" 2>&1; RC=$?
check "exit 0" [ "$RC" = 0 ]
check "cron job removed" [ "$(cron_entries)" = 0 ]
check "rhttpproxy endpoint removed" eval '! grep -q acme-challenge /etc/vmware/rhttpproxy/endpoints.conf'
check "original certificate restored and served" eval 'same_as "$W/initial.crt" && key_matches && served_matches'
check "account key kept" [ -s /etc/acme-esxi/account.key ]
check "decoy never run" not_called decoy
show_output_on_failure "$before"

echo
if [ "$FAILURES" -gt 0 ]; then
  echo "$FAILURES check(s) failed."
  exit 1
fi
echo "All checks passed."
