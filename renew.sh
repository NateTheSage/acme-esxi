#!/bin/sh
#
# acme-esxi: obtain and renew ACME certificates for VMware ESXi.
#
# Originally from w2c/letsencrypt-esxi, Copyright (c) Johannes Feichtner <johannes@web-wack.at>
# Modified for acme-esxi
#
# Released under the GNU GPLv3 License.
#
# Usage: renew.sh [renew|force-renew|dry-run|status|revert|selftest|uninstall]
#   renew        Renew the certificate if it is due (default; run daily by cron)
#   force-renew  Renew now, regardless of expiry
#   dry-run      Get a test certificate (Let's Encrypt staging) and install nothing
#   status       Show the current certificate, renewal decision and last result
#   revert       Re-install the certificate that was active before the last install
#   selftest     Check the configuration and prerequisites
#   uninstall    Remove the cron job and proxy route and restore the original certificate

set -eu
umask 077

LOCALDIR=$(dirname "$(readlink -f "$0")")
LOCALSCRIPT=$(basename "$0")
HELPER="$LOCALDIR/acme_esxi_helper.py"
DNS_HELPER="$LOCALDIR/acme_esxi_dns.py"
LE_PRODUCTION="https://acme-v02.api.letsencrypt.org/directory"
LE_STAGING="https://acme-staging-v02.api.letsencrypt.org/directory"

# --- Settings. Override any of these in renew.cfg -----------------------------
DOMAIN=$(grep "adv/Misc/HostName" /etc/vmware/esx.conf 2>/dev/null | awk '{print $3}' | xargs || true)
DIRECTORY_URL="$LE_PRODUCTION"
# CA bundle used to verify the ACME server's TLS certificate and to recognise
# certificates issued by this CA. Point it at your private CA's root when not
# using Let's Encrypt.
SSL_CERT_FILE="$LOCALDIR/ca-certificates.crt"
# Empty: follow the CA's renewal window (ARI), else renew with a third of the
# lifetime left. A number: renew when the certificate expires within that many days.
RENEW_DAYS=""
# If issuance fails and the installed certificate is expired or for another
# host name, fall back to a self-signed certificate (/sbin/generate-certificates).
REGENERATE_CERT=true
# After installing, check that port 443 serves the new certificate; roll back if not.
VERIFY_SERVED_CERT=true
VERIFY_TIMEOUT=120
# Where the account key, certificate backups and last result are kept.
# Default: the directory holding renew.cfg, else /etc/acme-esxi.
STATE_DIR=""
ACCOUNTKEY=""
# Certificate: rsa-2048 (default), rsa-3072, rsa-4096; ec-p256/ec-p384 are not
# documented as supported by ESXi. EXTRA_SANS: more host names, space-separated.
KEY_TYPE="rsa-2048"
REUSE_KEY=false
EXTRA_SANS=""
ACME_PROFILE=""
CONTACT_EMAIL=""
# External Account Binding, if the CA requires it (step-ca, ZeroSSL, some private CAs).
EAB_KID=""
EAB_HMAC_KEY=""
# Validation: http-01 (CA connects to port 80) or dns-01 (no inbound access needed).
CHALLENGE="http-01"
DNS_PROVIDER=""
DNS_HOOK=""
DNS_PROPAGATION_SECONDS=0
ACMEDNS_URL=""
ACMEDNS_USERNAME=""
ACMEDNS_PASSWORD=""
ACMEDNS_SUBDOMAIN=""
RFC2136_SERVER=""
RFC2136_PORT=53
RFC2136_PROTOCOL="udp"
RFC2136_ZONE=""
RFC2136_TSIG_NAME=""
RFC2136_TSIG_ALGORITHM="hmac-sha256"
RFC2136_TSIG_SECRET=""
# Directory for "dry-run". Default: Let's Encrypt staging when using Let's Encrypt,
# else DIRECTORY_URL (a private CA usually has no staging environment).
DRY_RUN_DIRECTORY_URL=""

SETTINGS="DOMAIN DIRECTORY_URL SSL_CERT_FILE RENEW_DAYS REGENERATE_CERT VERIFY_SERVED_CERT VERIFY_TIMEOUT
  STATE_DIR ACCOUNTKEY KEY_TYPE REUSE_KEY EXTRA_SANS ACME_PROFILE CONTACT_EMAIL EAB_KID EAB_HMAC_KEY
  CHALLENGE DNS_PROVIDER DNS_HOOK DNS_PROPAGATION_SECONDS ACMEDNS_URL ACMEDNS_USERNAME ACMEDNS_PASSWORD
  ACMEDNS_SUBDOMAIN RFC2136_SERVER RFC2136_PORT RFC2136_PROTOCOL RFC2136_ZONE RFC2136_TSIG_NAME
  RFC2136_TSIG_ALGORITHM RFC2136_TSIG_SECRET DRY_RUN_DIRECTORY_URL"

VMWARE_CRT="/etc/vmware/ssl/rui.crt"
VMWARE_KEY="/etc/vmware/ssl/rui.key"
ENDPOINTS_CONF="/etc/vmware/rhttpproxy/endpoints.conf"
CRONTAB="/var/spool/cron/crontabs/root"
LOCKDIR="/var/run/acme-esxi.lock"
CHALLENGE_PORT=8120

# Config: $ACME_ESXI_CONFIG, else /etc/acme-esxi/renew.cfg, else the first
# <datastore>/acme-esxi/renew.cfg. Datastores always survive reboots.
find_config() {
  if [ -n "${ACME_ESXI_CONFIG:-}" ]; then
    echo "$ACME_ESXI_CONFIG"
    return 0
  fi
  for f in /etc/acme-esxi/renew.cfg /vmfs/volumes/*/acme-esxi/renew.cfg; do
    if [ -r "$f" ]; then
      echo "$f"
      return 0
    fi
  done
}

# Read KEY=value settings as data: nothing in the file is executed. Values may
# be quoted with "..." or '...'; anything else ($(...), backticks, ;) is literal.
# Only known settings are accepted, and only from a root-owned file that is not
# group- or world-writable, since it can hold credentials.
load_config() {
  file=$1
  # shellcheck disable=SC2012 # BusyBox has no portable stat/find -printf
  perms=$(ls -ln "$file" | awk '{print $1, $3}')
  case "$perms" in
    ?????w????\ *|????????w?\ *)
      echo "Error: refusing to read $file: it is group- or world-writable (run: chmod 600 $file)" >&2
      exit 1 ;;
    *\ 0) ;;
    *)
      echo "Error: refusing to read $file: it is not owned by root" >&2
      exit 1 ;;
  esac
  known=" $(printf '%s' "$SETTINGS" | tr -s ' \n' '  ') "
  lineno=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    line=$(printf '%s' "$line" | tr -d '\r')
    line=${line#"${line%%[![:space:]]*}"}
    case "$line" in ''|'#'*) continue ;; esac
    line=${line#export }
    key=${line%%=*}
    value=${line#*=}
    if [ "$key" = "$line" ]; then
      echo "Warning: $file:$lineno: ignoring line without '='" >&2
      continue
    fi
    case "$key" in
      ''|*[!A-Z0-9_]*) echo "Warning: $file:$lineno: ignoring invalid setting name" >&2; continue ;;
    esac
    case "$known" in
      *" $key "*) ;;
      *) echo "Warning: $file:$lineno: unknown setting $key ignored" >&2; continue ;;
    esac
    case "$value" in
      \"*|\'*)
        case "$value" in \"*) q='"' ;; *) q="'" ;; esac
        rest=${value#?}
        case "$rest" in
          *"$q"*) ;;
          *) echo "Warning: $file:$lineno: missing closing quote, $key ignored" >&2; continue ;;
        esac
        value=${rest%%"$q"*}
        rest=${rest#*"$q"}
        rest=${rest#"${rest%%[![:space:]]*}"}
        case "$rest" in
          ''|'#'*) ;;
          *) echo "Warning: $file:$lineno: text after the closing quote of $key ignored" >&2 ;;
        esac ;;
      *)
        value=${value%%[[:space:]]#*}
        value=${value%"${value##*[![:space:]]}"} ;;
    esac
    eval "$key=\$value"
  done < "$file"
}

CONFIG_FILE=$(find_config)
if [ -r "$LOCALDIR/renew.cfg" ]; then
  load_config "$LOCALDIR/renew.cfg"
fi
if [ -n "$CONFIG_FILE" ]; then
  load_config "$CONFIG_FILE"
fi

if [ -z "$STATE_DIR" ]; then
  if [ -n "$CONFIG_FILE" ]; then STATE_DIR=$(dirname "$CONFIG_FILE"); else STATE_DIR="/etc/acme-esxi"; fi
fi
[ -n "$ACCOUNTKEY" ] || ACCOUNTKEY="$STATE_DIR/account.key"
BACKUP_DIR="$STATE_DIR/backup"
LAST_RESULT="$STATE_DIR/last-result"
CRON_CMD="/bin/sh $LOCALDIR/$LOCALSCRIPT renew"
export SSL_CERT_FILE

# --- Helpers -------------------------------------------------------------------
log() {
  echo "$@"
  logger -p daemon.info -t acme-esxi "$@" 2>/dev/null || true
}

log_error() {
  echo "$@" >&2
  logger -p daemon.err -t acme-esxi "$@" 2>/dev/null || true
}

die() {
  log_error "Error: $*"
  exit 1
}

WORK=""
HTTP_PID=""
HAVE_LOCK=""
ROUTE_ADDED=""
FIREWALL_OPENED=""
cleanup() {
  rc=$?
  stop_challenge_server
  remove_route
  close_firewall
  if [ -n "$WORK" ]; then rm -rf "$WORK"; fi
  if [ -n "$HAVE_LOCK" ]; then rm -rf "$LOCKDIR"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

acquire_lock() {
  if ! mkdir "$LOCKDIR" 2>/dev/null; then
    pid=$(cat "$LOCKDIR/pid" 2>/dev/null || true)
    if [ -z "$pid" ] || kill -0 "$pid" 2>/dev/null; then
      log_error "Another acme-esxi run (pid ${pid:-starting}) is in progress."
      exit 75
    fi
    log "Removing stale lock left by pid $pid."
    rm -rf "$LOCKDIR"
    mkdir "$LOCKDIR"
  fi
  HAVE_LOCK=1
  echo $$ > "$LOCKDIR/pid"
}

record_result() {
  mkdir -p "$STATE_DIR"
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') $*" > "$LAST_RESULT"
}

check_fqdn() {
  case "$DOMAIN" in
    *.*) ;;
    *) die "Hostname '${DOMAIN}' is not an FQDN." ;;
  esac
  bad_name=$(invalid_name) || die "Invalid host name '${bad_name}' in DOMAIN or EXTRA_SANS: use letters, digits, '-' and '.' only."
}

# Print the first name that is not a plain DNS host name and fail; succeed if all are.
# Keeps wildcards and other shell or openssl syntax out of the CSR and the checks below.
invalid_name() {
  for n in $(cert_names); do
    case "$n" in
      *[!A-Za-z0-9.-]*|.*|*.|*..*|-*) echo "$n"; return 1 ;;
    esac
  done
}

cert_fp() {
  openssl x509 -noout -fingerprint -sha256 -in "$1" 2>/dev/null | cut -d= -f2
}

# Is $1 a certificate chain issued by the CA(s) in SSL_CERT_FILE?
# rui.crt holds the full chain returned by the ACME server, so it also supplies the intermediates.
is_ours() {
  [ -r "$1" ] && openssl verify -CAfile "$SSL_CERT_FILE" -untrusted "$1" "$1" > /dev/null 2>&1
}

# Does certificate $1 carry DNS name $2 (default: the host name)?
has_san() {
  name_re=$(echo "${2:-$DOMAIN}" | sed 's/\./\\./g')
  openssl x509 -noout -text -in "$1" 2>/dev/null | grep -Eq "DNS:${name_re}(,|\$| )"
}

# All names the certificate must carry: the host name plus EXTRA_SANS.
cert_names() {
  echo "$DOMAIN"
  set -f  # split EXTRA_SANS on spaces, but never expand a '*' in it against files
  for n in $EXTRA_SANS; do [ "$n" = "$DOMAIN" ] || echo "$n"; done
  set +f
}

has_all_names() {
  for n in $(cert_names); do has_san "$1" "$n" || return 1; done
}

is_expired() {
  ! openssl x509 -checkend 0 -noout -in "$1" > /dev/null 2>&1
}

# Outbound HTTP/HTTPS (the httpClient ruleset) is opened for the run only, and
# closed again afterwards if it was closed before.
open_firewall() {
  state=$(esxcli network firewall ruleset list -r httpClient 2>/dev/null | awk '$1 == "httpClient" { print $2 }')
  case "$state" in
    true) ;;
    false)
      esxcli network firewall ruleset set -e true -r httpClient || return 1
      FIREWALL_OPENED=1 ;;
    *)
      log_error "Warning: could not read the httpClient firewall ruleset; enabling it and leaving it enabled."
      esxcli network firewall ruleset set -e true -r httpClient || return 1 ;;
  esac
}

close_firewall() {
  [ -n "$FIREWALL_OPENED" ] || return 0
  FIREWALL_OPENED=""
  esxcli network firewall ruleset set -e false -r httpClient \
    || log_error "Warning: could not disable the httpClient firewall ruleset again."
}

# Run daily at a random time per host so hosts don't all hit the CA at once.
# Replaces any older entry for this script (e.g. the former weekly job).
ensure_cron() {
  if grep -qF "$CRON_CMD" "$CRONTAB" 2>/dev/null; then
    return 0
  fi
  slot=$(python -c 'import random; print("%d %d" % (random.randrange(60), random.randrange(24)))')
  kill -HUP "$(pidof crond)" 2>/dev/null || true
  remove_cron_entries
  echo "$slot * * * $CRON_CMD" >> "$CRONTAB"
  crond
  log "Scheduled daily renewal check (cron: $slot * * *)."
}

remove_cron_entries() {
  [ -e "$CRONTAB" ] || return 0
  tmp="$CRONTAB.acme-esxi.$$"
  grep -vF "$LOCALDIR/" "$CRONTAB" > "$tmp" || true
  cat "$tmp" > "$CRONTAB"
  rm -f "$tmp"
}

# The rhttpproxy route for HTTP-01 exists only while a challenge is answered.
add_route() {
  if ! grep -q "acme-challenge" "$ENDPOINTS_CONF"; then
    echo "/.well-known/acme-challenge local $CHALLENGE_PORT redirect allow" >> "$ENDPOINTS_CONF" || return 1
    /etc/init.d/rhttpproxy restart > /dev/null 2>&1 || log_error "Warning: rhttpproxy restart failed."
  fi
  ROUTE_ADDED=1
}

# Remove the route if this run added it ($1 = force: also one left by an older version).
remove_route() {
  [ -n "$ROUTE_ADDED" ] || [ "${1:-}" = force ] || return 0
  ROUTE_ADDED=""
  grep -q "acme-challenge" "$ENDPOINTS_CONF" 2>/dev/null || return 0
  tmp="$ENDPOINTS_CONF.acme-esxi.$$"
  grep -v "acme-challenge" "$ENDPOINTS_CONF" > "$tmp" || true
  cat "$tmp" > "$ENDPOINTS_CONF"
  rm -f "$tmp"
  /etc/init.d/rhttpproxy restart > /dev/null 2>&1 || log_error "Warning: rhttpproxy restart failed."
}

stop_challenge_server() {
  [ -n "$HTTP_PID" ] || return 0
  kill "$HTTP_PID" 2>/dev/null || true
  wait "$HTTP_PID" 2>/dev/null || true
  HTTP_PID=""
}

# Make ESXi pick up a new rui.crt/rui.key. Only init scripts that declare an
# ssl_reset action are called; if none do, restart hostd and rhttpproxy.
reload_services() {
  found=""
  for s in /etc/init.d/*; do
    [ -f "$s" ] && [ -x "$s" ] || continue
    if grep -q "ssl_reset" "$s" 2> /dev/null; then
      found=1
      "$s" ssl_reset > /dev/null 2>&1 || log_error "Warning: $(basename "$s") ssl_reset failed."
    fi
  done
  if [ -z "$found" ]; then
    for s in hostd rhttpproxy; do
      if [ -x "/etc/init.d/$s" ]; then
        "/etc/init.d/$s" restart > /dev/null 2>&1 || log_error "Warning: $s restart failed."
      fi
    done
  fi
}

served_fp() {
  echo | openssl s_client -connect 127.0.0.1:443 -servername "$DOMAIN" 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true
}

# Wait until port 443 serves the certificate in $1.
verify_served() {
  [ "$VERIFY_SERVED_CERT" = true ] || return 0
  want=$(cert_fp "$1")
  waited=0
  while :; do
    [ "$(served_fp)" = "$want" ] && return 0
    [ "$waited" -ge "$VERIFY_TIMEOUT" ] && return 1
    sleep 2
    waited=$((waited + 2))
  done
}

# Check a freshly issued certificate before it goes anywhere near ESXi.
validate_cert() {
  crt=$1
  key=$2
  if [ "$(openssl x509 -noout -pubkey -in "$crt" 2>/dev/null)" != "$(openssl pkey -pubout -in "$key" 2>/dev/null)" ]; then
    log_error "Validation failed: certificate does not match the private key."
    return 1
  fi
  for n in $(cert_names); do
    if ! has_san "$crt" "$n"; then
      log_error "Validation failed: certificate does not include ${n}."
      return 1
    fi
  done
  if [ "${3:-}" != no-chain ] && ! is_ours "$crt"; then
    log_error "Validation failed: certificate chain does not verify against ${SSL_CERT_FILE}."
    return 1
  fi
  if is_expired "$crt"; then
    log_error "Validation failed: certificate is already expired."
    return 1
  fi
}

# Install $1/$2 as rui.crt/rui.key, keeping backups; roll back if ESXi does not serve it.
install_cert() {
  new_crt=$1
  new_key=$2
  mkdir -p "$BACKUP_DIR" || return 1
  if [ -e "$VMWARE_CRT" ]; then
    # The certificate acme-esxi first replaced, restored on uninstall.
    if [ ! -e "$BACKUP_DIR/original.crt" ] && ! is_ours "$VMWARE_CRT"; then
      cp "$VMWARE_CRT" "$BACKUP_DIR/original.crt" || return 1
      cp "$VMWARE_KEY" "$BACKUP_DIR/original.key" || return 1
    fi
    cp "$VMWARE_CRT" "$BACKUP_DIR/previous.crt" || return 1
    cp "$VMWARE_KEY" "$BACKUP_DIR/previous.key" || return 1
  fi
  # Write in place to keep the files' existing ownership and permissions.
  cat "$new_key" > "$VMWARE_KEY" || return 1
  cat "$new_crt" > "$VMWARE_CRT" || return 1
  reload_services
  if verify_served "$new_crt"; then
    return 0
  fi
  log_error "ESXi is not serving the new certificate after ${VERIFY_TIMEOUT}s; rolling back."
  if [ -e "$BACKUP_DIR/previous.crt" ]; then
    cat "$BACKUP_DIR/previous.key" > "$VMWARE_KEY"
    cat "$BACKUP_DIR/previous.crt" > "$VMWARE_CRT"
    reload_services
  fi
  return 1
}

ensure_account_key() {
  [ -s "$ACCOUNTKEY" ] && return 0
  mkdir -p "$(dirname "$ACCOUNTKEY")" || return 1
  if [ -s "$LOCALDIR/esxi_account.key" ]; then
    log "Migrating ACME account key to $ACCOUNTKEY."
    cp "$LOCALDIR/esxi_account.key" "$ACCOUNTKEY" || return 1
  else
    log "Creating ACME account key at $ACCOUNTKEY."
    openssl genrsa -out "$ACCOUNTKEY" 4096 2> /dev/null || return 1
  fi
  chmod 0600 "$ACCOUNTKEY"
}

# Write a new private key of KEY_TYPE to $1.
generate_key() {
  case "$KEY_TYPE" in
    rsa-2048|rsa-3072|rsa-4096) openssl genrsa -out "$1" "${KEY_TYPE#rsa-}" 2> /dev/null ;;
    ec-p256) openssl ecparam -name prime256v1 -genkey -noout -out "$1" ;;
    ec-p384) openssl ecparam -name secp384r1 -genkey -noout -out "$1" ;;
    *) log_error "Unknown KEY_TYPE '$KEY_TYPE' (use rsa-2048, rsa-3072, rsa-4096, ec-p256 or ec-p384)."; return 1 ;;
  esac
}

# Does key $1 match KEY_TYPE?
key_is_type() {
  case "$KEY_TYPE" in
    rsa-*) bits=${KEY_TYPE#rsa-} ;;
    ec-p256) bits=256 ;;
    ec-p384) bits=384 ;;
    *) return 1 ;;
  esac
  openssl pkey -in "$1" -noout -text 2> /dev/null | head -n 1 | grep -q "(${bits} bit"
}

# Domain key for the next certificate: reused from STATE_DIR with REUSE_KEY=true.
prepare_domain_key() {
  if [ "$REUSE_KEY" = true ]; then
    if [ -s "$STATE_DIR/domain.key" ] && key_is_type "$STATE_DIR/domain.key"; then
      log "Reusing the private key in $STATE_DIR/domain.key."
    else
      generate_key "$STATE_DIR/domain.key" || return 1
    fi
    cp "$STATE_DIR/domain.key" "$WORK/domain.key"
  else
    generate_key "$WORK/domain.key"
  fi
}

# Obtain a certificate from directory $1 into $WORK/domain.crt.
# Called from an "if", where set -e does not apply: every step checks for errors.
issue() {
  directory=$1
  WORK="/tmp/acme-esxi.$$"
  rm -rf "$WORK"
  mkdir "$WORK" || return 1
  mkdir -p "$WORK/www/.well-known/acme-challenge" || return 1

  ensure_account_key || return 1
  prepare_domain_key || return 1
  sans=""
  for n in $(cert_names); do sans="${sans:+$sans,}DNS:$n"; done
  # Names in subjectAltName as well as CN: some ACME CAs only look at SANs.
  # A generated config (rather than -addext) keeps this working with OpenSSL 1.0.x.
  printf '[req]\ndistinguished_name=dn\nreq_extensions=ext\nprompt=no\n[dn]\nCN=%s\n[ext]\nsubjectAltName=%s\n' \
    "$DOMAIN" "$sans" > "$WORK/csr.cnf" || return 1
  openssl req -new -sha256 -key "$WORK/domain.key" -config "$WORK/csr.cnf" -out "$WORK/domain.csr" || return 1

  set -- --account-key "$ACCOUNTKEY" --csr "$WORK/domain.csr" --directory-url "$directory" --challenge "$CHALLENGE"
  if [ "$CHALLENGE" = dns-01 ]; then
    set -- "$@" --dns-wait "$DNS_PROPAGATION_SECONDS"
    if grep -q "acme-challenge" "$ENDPOINTS_CONF" 2>/dev/null; then
      log "Removing the HTTP-01 proxy route left by an earlier version (not needed for dns-01)."
      remove_route force
    fi
  else
    add_route || return 1
    # Loopback only, GET/HEAD for challenge tokens only; keys stay outside the web root.
    python "$HELPER" serve --dir "$WORK/www/.well-known/acme-challenge" --port "$CHALLENGE_PORT" > /dev/null 2>&1 &
    HTTP_PID=$!
    set -- "$@" --acme-dir "$WORK/www/.well-known/acme-challenge"
  fi
  [ -n "$ACME_PROFILE" ] && set -- "$@" --profile="$ACME_PROFILE"
  [ -n "$CONTACT_EMAIL" ] && set -- "$@" --contact "mailto:$CONTACT_EMAIL"
  [ -n "$EAB_KID" ] && set -- "$@" --eab-kid="$EAB_KID"
  # ARI: tell the CA which certificate this one replaces (only for our own, same CA).
  if [ "$directory" = "$DIRECTORY_URL" ] && is_ours "$VMWARE_CRT"; then
    if certid=$(python "$HELPER" certid --cert "$VMWARE_CRT" 2> /dev/null); then
      # "=" form: a base64url CertID can start with "-", which argparse would take for an option.
      set -- "$@" --replaces="$certid"
    fi
  fi

  # Secrets reach the client through its environment only, never its command line.
  issued=0
  (
    export EAB_HMAC_KEY DNS_PROVIDER DNS_HOOK ACMEDNS_URL ACMEDNS_USERNAME ACMEDNS_PASSWORD ACMEDNS_SUBDOMAIN \
      RFC2136_SERVER RFC2136_PORT RFC2136_PROTOCOL RFC2136_ZONE RFC2136_TSIG_NAME RFC2136_TSIG_ALGORITHM RFC2136_TSIG_SECRET
    exec python "$LOCALDIR/acme_tiny.py" "$@"
  ) > "$WORK/domain.crt" || issued=1
  # Close the HTTP-01 path as soon as validation is over, whether or not it worked.
  stop_challenge_server
  remove_route
  if [ "$issued" != 0 ]; then
    log_error "The ACME CA did not issue a certificate."
    return 1
  fi
}

issue_and_install() {
  issue "$DIRECTORY_URL" || return 1
  validate_cert "$WORK/domain.crt" "$WORK/domain.key" || return 1
  install_cert "$WORK/domain.crt" "$WORK/domain.key" || return 1
}

dry_run_directory() {
  if [ -n "$DRY_RUN_DIRECTORY_URL" ]; then
    echo "$DRY_RUN_DIRECTORY_URL"
  elif [ "$DIRECTORY_URL" = "$LE_PRODUCTION" ]; then
    echo "$LE_STAGING"
  else
    echo "$DIRECTORY_URL"
  fi
}

# Print "renew<TAB>reason" or "wait<TAB>reason" for the installed certificate.
renewal_decision() {
  if [ ! -e "$VMWARE_CRT" ]; then
    printf 'renew\tno certificate installed\n'
  elif ! has_san "$VMWARE_CRT"; then
    printf 'renew\tinstalled certificate is not for %s\n' "$DOMAIN"
  elif ! has_all_names "$VMWARE_CRT"; then
    printf 'renew\tinstalled certificate is missing a name from EXTRA_SANS\n'
  elif ! is_ours "$VMWARE_CRT"; then
    printf 'renew\tinstalled certificate was not issued by the configured ACME CA\n'
  elif [ -n "$RENEW_DAYS" ]; then
    python "$HELPER" decide --cert "$VMWARE_CRT" --directory-url "$DIRECTORY_URL" --renew-days "$RENEW_DAYS"
  else
    python "$HELPER" decide --cert "$VMWARE_CRT" --directory-url "$DIRECTORY_URL"
  fi
}

# --- Commands ------------------------------------------------------------------
warn_key_type() {
  case "$KEY_TYPE" in
    ec-*) log_error "Warning: KEY_TYPE=$KEY_TYPE. VMware documents only RSA keys for ESXi certificates; if the host client stops working, run: $0 revert" ;;
  esac
}

cmd_renew() {
  force=$1
  check_fqdn
  warn_key_type
  acquire_lock
  ensure_cron
  open_firewall || die "Could not enable outbound HTTPS (httpClient firewall ruleset)."

  if [ "$force" = 1 ]; then
    log "Forced renewal requested."
  else
    decision=$(renewal_decision) || die "Could not decide whether to renew."
    reason=$(printf '%s' "$decision" | cut -f2-)
    case "$decision" in
      renew*) log "Renewing: $reason" ;;
      *)
        log "Not renewing: $reason"
        record_result "ok: certificate valid ($reason)"
        return 0
        ;;
    esac
  fi

  if issue_and_install; then
    log "Success: obtained and installed a certificate valid until $(openssl x509 -enddate -noout -in "$VMWARE_CRT" | cut -d= -f2-)."
    record_result "ok: certificate renewed"
    return 0
  fi

  record_result "failed: no certificate installed (see syslog)"
  if [ "$REGENERATE_CERT" = true ] && { [ ! -e "$VMWARE_CRT" ] || is_expired "$VMWARE_CRT" || ! has_san "$VMWARE_CRT"; }; then
    log_error "Error: no usable certificate. Generating a self-signed certificate."
    /sbin/generate-certificates
    reload_services
  else
    log_error "Error: renewal failed. Keeping the existing certificate."
  fi
  exit 1
}

cmd_dry_run() {
  check_fqdn
  warn_key_type
  acquire_lock
  open_firewall || die "Could not enable outbound HTTPS (httpClient firewall ruleset)."
  directory=$(dry_run_directory)
  log "Dry run against $directory ($CHALLENGE). Nothing will be installed."
  issue "$directory" || die "Dry run failed: no certificate issued."
  # Staging certificates chain to test roots that are not in SSL_CERT_FILE.
  if [ "$directory" = "$DIRECTORY_URL" ]; then chain=""; else chain=no-chain; fi
  validate_cert "$WORK/domain.crt" "$WORK/domain.key" $chain || die "Dry run failed: the issued certificate did not validate."
  log "Dry run succeeded: issued a certificate for $(cert_names | tr '\n' ' ')(not installed)."
}

cmd_revert() {
  acquire_lock
  [ -e "$BACKUP_DIR/previous.crt" ] || die "No previous certificate in $BACKUP_DIR."
  cp "$VMWARE_CRT" "$BACKUP_DIR/revert.crt"
  cp "$VMWARE_KEY" "$BACKUP_DIR/revert.key"
  cat "$BACKUP_DIR/previous.key" > "$VMWARE_KEY"
  cat "$BACKUP_DIR/previous.crt" > "$VMWARE_CRT"
  mv "$BACKUP_DIR/revert.crt" "$BACKUP_DIR/previous.crt"
  mv "$BACKUP_DIR/revert.key" "$BACKUP_DIR/previous.key"
  reload_services
  verify_served "$VMWARE_CRT" || die "ESXi is not serving the reverted certificate."
  log "Reverted to the previous certificate (valid until $(openssl x509 -enddate -noout -in "$VMWARE_CRT" | cut -d= -f2-))."
  record_result "ok: reverted to previous certificate"
}

cmd_uninstall() {
  acquire_lock
  kill -HUP "$(pidof crond)" 2>/dev/null || true
  remove_cron_entries
  crond 2>/dev/null || true
  remove_route force
  if is_ours "$VMWARE_CRT"; then
    if [ -e "$BACKUP_DIR/original.crt" ]; then
      log "Restoring the certificate that was installed before acme-esxi."
      cat "$BACKUP_DIR/original.key" > "$VMWARE_KEY"
      cat "$BACKUP_DIR/original.crt" > "$VMWARE_CRT"
    else
      log "No original certificate backed up; generating a self-signed certificate."
      /sbin/generate-certificates
    fi
    reload_services
  fi
  log "acme-esxi removed. Account key and backups are kept in $STATE_DIR."
}

cmd_status() {
  echo "Host name:       ${DOMAIN:-<not set>}"
  echo "Config file:     ${CONFIG_FILE:-<none, using defaults>}"
  case "$STATE_DIR" in
    /vmfs/volumes/*) persist="on a datastore" ;;
    *) persist="not on a datastore: may not survive a reboot" ;;
  esac
  echo "State directory: $STATE_DIR ($persist)"
  echo "ACME directory:  $DIRECTORY_URL${ACME_PROFILE:+ (profile $ACME_PROFILE)}"
  echo "Validation:      $CHALLENGE${DNS_PROVIDER:+ via $DNS_PROVIDER}"
  echo "Names:           $(cert_names | tr '\n' ' ')(key $KEY_TYPE${REUSE_KEY:+, reuse=$REUSE_KEY})"
  if [ -e "$VMWARE_CRT" ]; then
    echo "Certificate:     $(openssl x509 -noout -issuer -in "$VMWARE_CRT" | sed 's/^issuer= *//')"
    echo "Expires:         $(openssl x509 -noout -enddate -in "$VMWARE_CRT" | cut -d= -f2-)"
    if is_ours "$VMWARE_CRT"; then echo "Issued by CA:    yes"; else echo "Issued by CA:    no"; fi
  else
    echo "Certificate:     <none>"
  fi
  if decision=$(renewal_decision 2>&1); then
    echo "Next action:     $(printf '%s' "$decision" | cut -f1): $(printf '%s' "$decision" | cut -f2-)"
  else
    echo "Next action:     unknown ($decision)"
  fi
  sched=$(grep -F "$CRON_CMD" "$CRONTAB" 2>/dev/null | awk '{print $1, $2, $3, $4, $5}' || true)
  echo "Schedule:        ${sched:-<not scheduled>}"
  echo "Last result:     $(cat "$LAST_RESULT" 2>/dev/null || echo '<never run>')"
}

cmd_selftest() {
  failures=0
  ok() { echo "PASS  $*"; }
  warn() { echo "WARN  $*"; }
  bad() { echo "FAIL  $*"; failures=$((failures + 1)); }

  case "$DOMAIN" in *.*) ok "host name ${DOMAIN} is an FQDN" ;; *) bad "host name '${DOMAIN}' is not an FQDN" ;; esac
  if bad_name=$(invalid_name); then ok "all certificate names are valid host names"; else bad "invalid host name '${bad_name}' in DOMAIN or EXTRA_SANS"; fi
  for tool in python openssl; do
    if command -v "$tool" > /dev/null 2>&1; then ok "$tool is available"; else bad "$tool not found"; fi
  done
  if [ -f "$HELPER" ] && [ -f "$LOCALDIR/acme_tiny.py" ]; then ok "helper scripts present"; else bad "helper scripts missing from $LOCALDIR"; fi
  if grep -q "BEGIN CERTIFICATE" "$SSL_CERT_FILE" 2>/dev/null; then
    ok "CA bundle $SSL_CERT_FILE"
  else
    bad "CA bundle $SSL_CERT_FILE is missing or has no certificates"
  fi
  if [ -n "$CONFIG_FILE" ]; then
    # shellcheck disable=SC2012 # BusyBox has no portable stat/find -printf
    perms=$(ls -ln "$CONFIG_FILE" | awk '{print $1, $3}')
    case "$perms" in
      ?????w????\ *|????????w?\ *) warn "config $CONFIG_FILE is group/world-writable ($perms)" ;;
      *\ 0) ok "config $CONFIG_FILE" ;;
      *) warn "config $CONFIG_FILE is not owned by root ($perms)" ;;
    esac
  else
    ok "no config file; using defaults"
  fi
  if mkdir -p "$STATE_DIR" 2>/dev/null && [ -w "$STATE_DIR" ]; then
    case "$STATE_DIR" in
      /vmfs/volumes/*) ok "state directory $STATE_DIR is on a datastore" ;;
      *) warn "state directory $STATE_DIR may not survive a reboot; consider <datastore>/acme-esxi/renew.cfg" ;;
    esac
  else
    bad "state directory $STATE_DIR is not writable"
  fi
  # Opened for the check like for a renewal, and restored on exit.
  if open_firewall; then
    if [ -n "$FIREWALL_OPENED" ]; then
      ok "httpClient firewall ruleset is off between runs (acme-esxi opens it during runs)"
    else
      ok "httpClient firewall ruleset is enabled"
    fi
  else
    bad "could not enable the httpClient firewall ruleset"
  fi
  if out=$(python "$HELPER" directory --directory-url "$DIRECTORY_URL" 2>&1); then
    ok "ACME directory $DIRECTORY_URL is reachable"
  else
    bad "ACME directory $DIRECTORY_URL: $out"
  fi
  case "$KEY_TYPE" in
    rsa-2048|rsa-3072|rsa-4096) ok "key type $KEY_TYPE" ;;
    ec-p256|ec-p384) warn "key type $KEY_TYPE: VMware documents only RSA keys for ESXi certificates" ;;
    *) bad "unknown KEY_TYPE '$KEY_TYPE'" ;;
  esac
  case "${EAB_KID:+kid}/${EAB_HMAC_KEY:+key}" in
    kid/|/key) bad "set both EAB_KID and EAB_HMAC_KEY, or neither" ;;
    kid/key) ok "External Account Binding configured (key id $EAB_KID)" ;;
  esac
  case "$CHALLENGE" in
    http-01) ok "validation http-01: the CA must reach http://${DOMAIN}/ on port 80" ;;
    dns-01)
      if out=$(
        export DNS_PROVIDER DNS_HOOK ACMEDNS_URL ACMEDNS_USERNAME ACMEDNS_PASSWORD ACMEDNS_SUBDOMAIN \
          RFC2136_SERVER RFC2136_PORT RFC2136_PROTOCOL RFC2136_ZONE RFC2136_TSIG_NAME RFC2136_TSIG_ALGORITHM RFC2136_TSIG_SECRET
        # shellcheck disable=SC2046 # one argument per host name
        python "$DNS_HELPER" check $(cert_names) 2>&1
      ); then
        ok "validation dns-01 via ${DNS_PROVIDER}: $out"
      else
        bad "validation dns-01: $out"
      fi
      if [ "$DNS_PROVIDER" = rfc2136 ] && [ "$RFC2136_PORT" != 53 ]; then
        warn "RFC2136_PORT=$RFC2136_PORT: ESXi's firewall allows outbound DNS on port 53 only (the dns ruleset); another port needs a custom ruleset"
      fi ;;
    *) bad "CHALLENGE must be http-01 or dns-01 (got '$CHALLENGE')" ;;
  esac
  if grep -qF "$CRON_CMD" "$CRONTAB" 2>/dev/null; then ok "daily renewal is scheduled"; else warn "renewal is not scheduled yet (added on the next run)"; fi
  [ "$failures" -eq 0 ]
}

case "${1:-renew}" in
  renew) cmd_renew 0 ;;
  force-renew) cmd_renew 1 ;;
  dry-run) cmd_dry_run ;;
  status) cmd_status ;;
  revert) cmd_revert ;;
  selftest) cmd_selftest ;;
  uninstall) cmd_uninstall ;;
  -h|--help|help) sed -n '10,17p' "$0" ;;
  *)
    echo "Usage: $LOCALSCRIPT [renew|force-renew|dry-run|status|revert|selftest|uninstall]" >&2
    exit 2
    ;;
esac
