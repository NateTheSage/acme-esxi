#!/bin/bash
# shellcheck disable=SC2016 # stub bodies use $1/$* that must expand when the stub runs
#
# End-to-end test for renew.sh against Pebble (Let's Encrypt's ACME test server)
# on a mocked ESXi host.
#
# Real: the ACME exchange, HTTP-01 and DNS-01 validation, ACME Renewal
# Information (ARI), profiles, External Account Binding (a second Pebble that
# requires it), a BIND server taking RFC 2136 updates (also behind the hook and
# acme-dns scenarios), and a TLS server on 127.0.0.1:443 serving rui.crt (so the
# "is ESXi serving the new certificate?" check and rollback are exercised for real).
# Mocked: esx.conf, /etc/vmware/ssl, rhttpproxy (port-80 forwarder to :8120,
# plus an ssl_reset that reloads the :443 server), esxcli, crond, logger,
# /sbin/generate-certificates and /etc/init.d. renew.sh runs under BusyBox ash,
# like ESXi's /bin/sh, installed at /opt/acme-esxi as the VIB does.
#
# Requirements: Linux, root, unshare, busybox, openssl, python3, curl,
#               BIND (named, nsupdate, dig, tsig-keygen; Debian: bind9 bind9-dnsutils),
#               pebble on PATH, or in $PEBBLE_BIN:
#   go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest
#
# Usage: sudo tests/e2e-pebble.sh
#
# Everything ESXi-specific is mounted inside a private mount namespace, so the
# host's /etc, /opt, /run and /usr/sbin are never modified.

set -u

REPO=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)

if [ "${ACME_ESXI_IN_NS:-}" != 1 ]; then
  [ "$(id -u)" = 0 ] || { echo "must run as root (uses a private mount namespace)"; exit 2; }
  for t in unshare busybox openssl python3 curl named nsupdate dig tsig-keygen; do
    command -v "$t" > /dev/null || { echo "missing required tool: $t"; exit 2; }
  done
  export ACME_ESXI_IN_NS=1
  exec unshare -m "$0" "$@"
fi

BIN=${PEBBLE_BIN:-$(dirname "$(command -v pebble 2>/dev/null || echo /nonexistent/pebble)")}
[ -x "$BIN/pebble" ] || { echo "pebble not found (set PEBBLE_BIN)"; exit 2; }

W=$(mktemp -d)
PIDS=""
cleanup() {
  [ -f "$W/s_server.pid" ] && kill "$(cat "$W/s_server.pid")" 2>/dev/null
  [ -f "$W/bind/named.pid" ] && kill "$(cat "$W/bind/named.pid")" 2>/dev/null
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
mkdir -p "$W"/{etc_vmware/ssl,etc_vmware/rhttpproxy,cron,initd,run,stubs,pebble,etc_acme,datastore,bind}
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
cat > "$W/stubs/esxcli" << EOF
#!/bin/sh
echo "esxcli \$*" >> $W/calls.log
case "\$*" in
  "network firewall ruleset list -r "*)
    printf 'Name        Enabled\n----------  -------\n%s  %s\n' "\$6" "\$(cat $W/fw-\$6 2> /dev/null || echo false)" ;;
  "network firewall ruleset set -e "*" -r "*) echo "\$6" > $W/fw-\$8 ;;
esac
EOF
echo false > "$W/fw-httpClient"
printf '#!/bin/sh\ntrue\n' > "$W/stubs/crond"
printf '#!/bin/sh\nexec python3 "$@"\n' > "$W/stubs/python"
printf '#!/bin/sh\nshift 4; echo "$*" >> %s/syslog.log\n' "$W" > "$W/stubs/logger"
chmod +x /usr/sbin/generate-certificates /etc/init.d/* "$W"/stubs/*
export PATH="$W/stubs:$PATH"
/etc/init.d/rhttpproxy ssl_reset

# rhttpproxy stand-in for the challenge route: port 80 forwards to 8120, but
# only while endpoints.conf has the route (like rhttpproxy after a restart).
cat > "$W/fwd.py" << 'PY'
import http.server, urllib.request
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if "acme-challenge local 8120" not in open("/etc/vmware/rhttpproxy/endpoints.conf").read():
            self.send_response(404); self.end_headers(); return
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
# BIND: authoritative for lab.example on 127.0.0.1:8053, updatable with a TSIG
# key. Pebble resolves names and checks TXT records through it.
B="$W/bind"
tsig-keygen -a hmac-sha256 acme-key > "$B/key.conf"
TSIG_SECRET=$(sed -n 's/.*secret "\(.*\)";/\1/p' "$B/key.conf")
cat > "$B/named.conf" << EOF
include "$B/key.conf";
options { directory "$B"; listen-on port 8053 { 127.0.0.1; }; listen-on-v6 { none; };
  pid-file "$B/named.pid"; recursion no; dnssec-validation no; };
zone "lab.example" { type primary; file "$B/lab.example.zone"; allow-update { key acme-key; }; };
EOF
cat > "$B/lab.example.zone" << 'EOF'
$TTL 60
@ IN SOA ns.lab.example. admin.lab.example. 1 60 60 600 60
@ IN NS ns.lab.example.
ns IN A 127.0.0.1
esxi IN A 127.0.0.1
esxi-alias IN A 127.0.0.1
EOF
named -c "$B/named.conf" > "$B/named.log" 2>&1 || { echo "named did not start:"; cat "$B/named.log"; exit 2; }
for _ in $(seq 50); do [ -n "$(dig @127.0.0.1 -p 8053 +short SOA lab.example 2> /dev/null)" ] && break; sleep 0.2; done
nsup() { printf 'server 127.0.0.1 8053\nzone lab.example\n%s\nsend\n' "$1" | nsupdate -k "$B/key.conf"; }
txt() { dig @127.0.0.1 -p 8053 +short TXT "$1"; }

# Two CAs (no authorization reuse, so every order is validated afresh): the main one offers profiles; the second requires External Account Binding.
EAB_KEY=zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W
pebble_cfg() { # <directory port> <management port> <EAB required>
  cat << JS
{"pebble":{"listenAddress":"127.0.0.1:$1","managementListenAddress":"127.0.0.1:$2",
 "certificate":"$P/tls.crt","privateKey":"$P/tls.key","httpPort":8120,"tlsPort":5001,
 "ocspResponderURL":"","externalAccountBindingRequired":$3,
 "externalAccountMACKeys":{"kid-1":"$EAB_KEY"},
 "profiles":{"default":{"description":"90 days","validityPeriod":7776000},
             "shortlived":{"description":"6 days","validityPeriod":518400}}}}
JS
}
pebble_cfg 14000 15000 false > "$P/pebble.json"
pebble_cfg 14002 15002 true > "$P/pebble-eab.json"
for c in pebble pebble-eab; do
  PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 PEBBLE_AUTHZREUSE=0 "$BIN/pebble" -config "$P/$c.json" -dnsserver 127.0.0.1:8053 \
    > "$P/$c.log" 2>&1 & PIDS="$PIDS $!"
done
for m in 15000 15002; do
  for _ in $(seq 100); do curl -sfk "https://127.0.0.1:$m/roots/0" -o "$P/root-$m.crt" && break; sleep 0.2; done
  [ -s "$P/root-$m.crt" ] || { echo "pebble ($m) did not start:"; cat "$P"/pebble*.log; exit 2; }
done
cat "$P/tlsroot.crt" "$P/root-15000.crt" "$P/root-15002.crt" > "$P/bundle.crt"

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
cp "$REPO"/{renew.sh,acme_tiny.py,acme_esxi_helper.py,acme_esxi_dns.py,ca-certificates.crt} /opt/acme-esxi/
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
  cat "$W/out.log" >> "$W/all-output.log"
}
fw() { cat "$W/fw-httpClient"; }
no_route() { ! grep -q acme-challenge /etc/vmware/rhttpproxy/endpoints.conf; }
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
check "proxy route removed again after validation" no_route
check "rhttpproxy restarted to add and to remove the route" [ "$(grep -c "rhttpproxy restart" "$W/calls.log")" = 2 ]
check "httpClient opened for the run and closed again" eval 'called "set -e true -r httpClient" && called "set -e false -r httpClient" && [ "$(fw)" = false ]'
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
reps=$(grep -c "is a replacement of" "$P/pebble.log")
run "CA moves the ARI window to now: renews"
check "exit 0" [ "$RC" = 0 ]
check "logged ARI reason" logged "Renewing: inside the CA's suggested renewal window"
check "rui.crt replaced, served" eval 'replaced && served_matches'
check "order told the CA which certificate it replaces" [ "$(grep -c "is a replacement of" "$P/pebble.log")" -gt "$reps" ]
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
check "CA refused 'replaces' for an already-replaced cert; retried without" logged "CA refused 'replaces'"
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
check "route removed and firewall closed after a failure" eval 'no_route && [ "$(fw)" = false ]'
check "error sent to syslog" grep -q "Keeping the existing certificate" "$W/syslog.log"
check "last result says failed" grep -q "failed" /etc/acme-esxi/last-result
set_hostname esxi2.lab.example
run "CA unreachable, cert for another host name: self-signed fallback"
check "exit 1" [ "$RC" = 1 ]
check "generate-certificates called" called generate-certificates
set_hostname esxi.lab.example
show_output_on_failure "$before"

before=$FAILURES
cfg
echo true > "$W/fw-httpClient"
run "httpClient already enabled by the admin: left enabled" force-renew
check "exit 0, no firewall changes" eval '[ "$RC" = 0 ] && not_called "ruleset set" && [ "$(fw)" = true ]'
echo false > "$W/fw-httpClient"
cfg 'DIRECTORY_URL="http://localhost:14000/dir"'
run "plain-http ACME directory: refused" force-renew
check "exit 1, unchanged" eval '[ "$RC" = 1 ] && unchanged && logged "must be https"'
run "selftest with a plain-http directory fails" selftest
check "exit 1 with FAIL line" eval '[ "$RC" = 1 ] && logged "^FAIL  ACME directory.*only https"'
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

# --- Phase 2: DNS-01, key options, SANs, profiles, EAB, dry run, config parsing ---
CH=_acme-challenge.esxi.lab.example
RFC2136="CHALLENGE=dns-01
DNS_PROVIDER=rfc2136
RFC2136_SERVER=127.0.0.1
RFC2136_PORT=8053
RFC2136_TSIG_NAME=acme-key
RFC2136_TSIG_SECRET=$TSIG_SECRET"
key_bits() { openssl pkey -in "$RUIKEY" -noout -text 2> /dev/null | head -n 1 | grep -q "($1 bit"; }
validity_days() {
  echo $(( ($(date -d "$(openssl x509 -noout -enddate -in "$RUI" | cut -d= -f2)" +%s) - \
    $(date -d "$(openssl x509 -noout -startdate -in "$RUI" | cut -d= -f2)" +%s)) / 86400 ))
}

before=$FAILURES
cfg "$RFC2136"
echo "/.well-known/acme-challenge local 8120 redirect allow" >> /etc/vmware/rhttpproxy/endpoints.conf
run "dns-01 via RFC 2136 (BIND, TSIG): renews" force-renew
check "exit 0" [ "$RC" = 0 ]
check "rui.crt replaced, chains, served" eval 'replaced && chain_ok && served_matches'
check "route left by an older version removed" eval 'no_route && logged "left by an earlier version"'
check "TXT record removed afterwards" [ -z "$(txt "$CH")" ]
show_output_on_failure "$before"

before=$FAILURES
run "selftest with dns-01 / rfc2136" selftest
check "exit 0, no FAIL" eval '[ "$RC" = 0 ] && ! logged "^FAIL"'
check "finds the zone through BIND" logged "^PASS .*answers for zone lab.example"
show_output_on_failure "$before"

before=$FAILURES
cfg "$RFC2136
RFC2136_TSIG_SECRET=c2VjcmV0LXRoYXQtYmluZC1kb2VzLW5vdC1rbm93Cg=="
run "rfc2136 with the wrong TSIG secret: fails, keeps cert" force-renew
check "exit 1, rui.crt unchanged" eval '[ "$RC" = 1 ] && unchanged'
check "error names BADSIG" logged "BADSIG"
check "no self-signed fallback" not_called generate-certificates
run "selftest with the wrong TSIG secret fails" selftest
check "exit 1 with FAIL line" eval '[ "$RC" = 1 ] && logged "^FAIL .*BADSIG"'
show_output_on_failure "$before"

before=$FAILURES
cfg "$RFC2136
EXTRA_SANS=\"esxi-alias.lab.example\""
run "EXTRA_SANS added: renews for both names"
check "exit 0" [ "$RC" = 0 ]
check "logged why" logged "missing a name from EXTRA_SANS"
check "certificate has both names" eval 'openssl x509 -noout -text -in "$RUI" | grep -q "DNS:esxi.lab.example, DNS:esxi-alias.lab.example"'
run "status lists the names" status
check "Names line" logged "Names:.*esxi.lab.example esxi-alias.lab.example"
show_output_on_failure "$before"

before=$FAILURES
cat > /etc/acme-esxi/dns-hook.sh << EOF
#!/bin/sh
# Snapshot every process's command line, to prove no secret is ever on one.
for f in /proc/[0-9]*/cmdline; do tr '\0' ' ' < "\$f" 2> /dev/null; echo; done >> $W/argv.log
echo "\$*" >> $W/hook.log
case "\$1" in
  add) printf 'server 127.0.0.1 8053\nzone lab.example\nupdate add %s. 60 TXT "%s"\nsend\n' "\${2%.}" "\$3" ;;
  del) printf 'server 127.0.0.1 8053\nzone lab.example\nupdate delete %s. TXT "%s"\nsend\n' "\${2%.}" "\$3" ;;
esac | nsupdate -k $B/key.conf
EOF
chmod 600 /etc/acme-esxi/dns-hook.sh  # not executable: run with /bin/sh
printf '%s\n' "$TSIG_SECRET" "$EAB_KEY" acme-pass-0123 wrong-acme-pass c2VjcmV0LXRoYXQtYmluZC1kb2VzLW5vdC1rbm93Cg== > "$W/secrets"
HOOK="CHALLENGE=dns-01
DNS_PROVIDER=hook
DNS_HOOK=/etc/acme-esxi/dns-hook.sh
RFC2136_TSIG_SECRET=$TSIG_SECRET
DIRECTORY_URL=https://localhost:14002/dir"
cfg "$HOOK"
run "CA requires External Account Binding, none configured: fails" force-renew
check "exit 1, rui.crt unchanged" eval '[ "$RC" = 1 ] && unchanged'
check "says EAB is required" logged "requires External Account Binding"
cfg "$HOOK
EAB_KID=kid-1"
run "selftest: EAB_KID without EAB_HMAC_KEY" selftest
check "exit 1 with FAIL line" eval '[ "$RC" = 1 ] && logged "^FAIL .*EAB"'
: > "$W/argv.log"; : > "$W/hook.log"
cfg "$HOOK
EAB_KID=kid-1
EAB_HMAC_KEY=$EAB_KEY"
run "EAB configured, dns-01 via a hook script: renews" force-renew
check "exit 0" [ "$RC" = 0 ]
check "rui.crt replaced, chains, served" eval 'replaced && chain_ok && served_matches'
check "hook added and removed the record" eval 'grep -q "^add $CH" "$W/hook.log" && grep -q "^del $CH" "$W/hook.log" && [ -z "$(txt "$CH")" ]'
check "while it ran, no command line held a secret" eval '[ -s "$W/argv.log" ] && grep -q acme_tiny.py "$W/argv.log" && ! grep -qF -f "$W/secrets" "$W/argv.log"'
show_output_on_failure "$before"

before=$FAILURES
cat > "$W/acmedns.py" << 'PY'
import http.server, json, ssl, subprocess, sys
keyconf, log, crt, key = sys.argv[1:5]
values = []
class H(http.server.BaseHTTPRequestHandler):
    def reply(self, code, body=b""):
        self.send_response(code); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        self.reply(200 if self.path == "/health" else 404)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if (self.path != "/update" or self.headers.get("X-Api-User") != "acme-user"
                or self.headers.get("X-Api-Key") != "acme-pass-0123" or body.get("subdomain") != "d420c923"):
            # Echo the key back, as a careless server might: it must not reach the logs.
            return self.reply(401, json.dumps({"error": "forbidden", "key": self.headers.get("X-Api-Key")}).encode())
        values.append(body["txt"]); del values[:-2]  # acme-dns keeps the two latest
        cmds = "server 127.0.0.1 8053\nzone lab.example\nupdate delete d420c923.auth.lab.example. TXT\n"
        cmds += "".join('update add d420c923.auth.lab.example. 60 TXT "%s"\n' % v for v in values) + "send\n"
        subprocess.run(["nsupdate", "-k", keyconf], input=cmds.encode(), check=True)
        open(log, "a").write("update %s\n" % body["txt"])
        self.reply(200, json.dumps({"txt": body["txt"]}).encode())
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", 8099), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(crt, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
python3 "$W/acmedns.py" "$B/key.conf" "$W/acmedns.log" "$P/tls.crt" "$P/tls.key" & PIDS="$PIDS $!"
nsup "update add $CH. 60 CNAME d420c923.auth.lab.example."
ACMEDNS="CHALLENGE=dns-01
DNS_PROVIDER=acme-dns
ACMEDNS_URL=https://localhost:8099
ACMEDNS_USERNAME=acme-user
ACMEDNS_SUBDOMAIN=d420c923"
cfg "$ACMEDNS
ACMEDNS_PASSWORD=acme-pass-0123"
sleep 0.5
run "selftest with acme-dns" selftest
check "exit 0, server reachable" eval '[ "$RC" = 0 ] && logged "^PASS .*acme-dns server https://localhost:8099 is reachable"'
run "dns-01 via acme-dns (CNAME delegation): renews" force-renew
check "exit 0, replaced, served" eval '[ "$RC" = 0 ] && replaced && served_matches'
check "acme-dns got one update" [ "$(grep -c '^update ' "$W/acmedns.log" 2> /dev/null)" = 1 ]
cfg "$ACMEDNS
ACMEDNS_PASSWORD=wrong-acme-pass"
run "acme-dns with the wrong password: fails, keeps cert" force-renew
check "exit 1, unchanged" eval '[ "$RC" = 1 ] && unchanged'
check "error shows the 401" logged "acme-dns update failed: 401"
check "echoed password redacted" eval 'logged "redacted ACMEDNS_PASSWORD" && ! grep -qF wrong-acme-pass "$W/out.log"'
cfg "$ACMEDNS
ACMEDNS_URL=http://localhost:8099
ACMEDNS_PASSWORD=acme-pass-0123"
run "acme-dns over plain http: refused" selftest
check "exit 1 with FAIL line" eval '[ "$RC" = 1 ] && logged "^FAIL .*ACMEDNS_URL must be https"'
nsup "update delete $CH. CNAME"
show_output_on_failure "$before"

before=$FAILURES
cfg "KEY_TYPE=rsa-3072"
run "KEY_TYPE=rsa-3072" force-renew
check "exit 0, 3072-bit key, served" eval '[ "$RC" = 0 ] && key_bits 3072 && key_matches && served_matches'
cfg "KEY_TYPE=ec-p256"
run "KEY_TYPE=ec-p256" force-renew
check "exit 0, P-256 key, served" eval '[ "$RC" = 0 ] && openssl pkey -in "$RUIKEY" -noout -text | grep -q prime256v1 && key_matches && served_matches'
check "warns that VMware documents only RSA" logged "VMware documents only RSA"
cfg "KEY_TYPE=dsa"
run "unknown KEY_TYPE" force-renew
check "exit 1, unchanged" eval '[ "$RC" = 1 ] && unchanged && logged "Unknown KEY_TYPE"'
cfg "EXTRA_SANS=\"*.lab.example\""
run "wildcard in EXTRA_SANS" force-renew
check "exit 1, unchanged, says why" eval '[ "$RC" = 1 ] && unchanged && logged "Invalid host name .\\*.lab.example."'
cfg "EXTRA_SANS=\"ok.lab.example,IP:10.0.0.1\""
run "openssl syntax in EXTRA_SANS" force-renew
check "exit 1, unchanged" eval '[ "$RC" = 1 ] && unchanged && logged "Invalid host name"'
show_output_on_failure "$before"

before=$FAILURES
cfg "REUSE_KEY=true"
run "REUSE_KEY=true, first run: creates the kept key" force-renew
check "exit 0, rui.key is the kept key" eval '[ "$RC" = 0 ] && cmp -s /etc/acme-esxi/domain.key "$RUIKEY"'
check "kept key is mode 600" [ "$(stat -c %a /etc/acme-esxi/domain.key)" = 600 ]
cp "$RUIKEY" "$W/kept.key"
run "REUSE_KEY=true, next run: same key, new certificate" force-renew
check "exit 0, replaced, same key" eval '[ "$RC" = 0 ] && replaced && cmp -s "$W/kept.key" "$RUIKEY" && logged "Reusing the private key"'
show_output_on_failure "$before"

before=$FAILURES
cfg "ACME_PROFILE=shortlived"
run "ACME_PROFILE=shortlived" force-renew
check "exit 0, certificate valid for at most 7 days" eval '[ "$RC" = 0 ] && [ "$(validity_days)" -le 7 ]'
cfg "ACME_PROFILE=nope"
run "ACME_PROFILE the CA does not offer" force-renew
check "exit 1, unchanged" eval '[ "$RC" = 1 ] && unchanged'
check "lists the offered profiles" logged "does not offer profile 'nope'. Offered: default, shortlived"
show_output_on_failure "$before"

before=$FAILURES
cfg
cp /etc/acme-esxi/backup/previous.crt "$W/prev-before-dry.crt"
run "dry-run: issues, installs nothing" dry-run
check "exit 0" [ "$RC" = 0 ]
check "rui.crt and backups unchanged" eval 'unchanged && cmp -s "$W/prev-before-dry.crt" /etc/acme-esxi/backup/previous.crt'
check "logged success" logged "Dry run succeeded"
cfg "DRY_RUN_DIRECTORY_URL=https://localhost:14002/dir
EAB_KID=kid-1
EAB_HMAC_KEY=$EAB_KEY"
run "dry-run against another CA" dry-run
check "exit 0, unchanged, used that CA" eval '[ "$RC" = 0 ] && unchanged && logged "Dry run against https://localhost:14002/dir"'
show_output_on_failure "$before"

before=$FAILURES
cfg "ACME_PROFILE=\$(touch $W/pwned)
CONTACT_EMAIL=\`touch $W/pwned\`
export KEY_TYPE=rsa-2048   # trailing comment
EXTRA_SANS=\"esxi-alias.lab.example\"   # quoted, then a comment
UNKNOWN_THING=1
PATH=/nonexistent"
run "config is data: nothing in it runs" status
check "exit 0, nothing executed" eval '[ "$RC" = 0 ] && [ ! -e "$W/pwned" ]'
check "the value is kept literally" grep -qF "profile \$(touch" "$W/out.log"
check "quoted value ends at its closing quote" logged "Names:.*esxi.lab.example esxi-alias.lab.example (key"
check "unknown setting warned about" logged "unknown setting UNKNOWN_THING ignored"
check "PATH is not a setting" logged "unknown setting PATH ignored"
chmod 666 /etc/acme-esxi/renew.cfg
run "world-writable config: refused" status
check "exit 1 with reason" eval '[ "$RC" = 1 ] && logged "group- or world-writable"'
chmod 600 /etc/acme-esxi/renew.cfg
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

echo; echo "== secrets"
check "no secret in any output or syslog line, across all runs" eval '[ -s "$W/all-output.log" ] && ! grep -qF -f "$W/secrets" "$W/all-output.log" "$W/syslog.log"'

echo
if [ "$FAILURES" -gt 0 ]; then
  echo "$FAILURES check(s) failed."
  exit 1
fi
echo "All checks passed."
