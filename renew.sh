#!/bin/sh
#
# Original script Copyright (c) Johannes Feichtner <johannes@web-wack.at>
# Modified slightly for acme-esxi
#
# Released under the GNU GPLv3 License.

DOMAIN=$(grep "adv/Misc/HostName" /etc/vmware/esx.conf | awk '{print $3}' | xargs)
LOCALDIR=$(dirname "$(readlink -f "$0")")
LOCALSCRIPT=$(basename "$0")

CONFDIR="/etc/acme-esxi"
ACMEDIR="$LOCALDIR/.well-known/acme-challenge"
DIRECTORY_URL="https://acme-v02.api.letsencrypt.org/directory"
# CA bundle used to verify the ACME server's TLS certificate and to recognise
# certificates issued by this CA. Point it at your private CA's root when not
# using Let's Encrypt.
SSL_CERT_FILE="$LOCALDIR/ca-certificates.crt"
RENEW_DAYS=30
# Fall back to a self-signed certificate (/sbin/generate-certificates) when
# issuance fails.
REGENERATE_CERT=true

ACCOUNTKEY="esxi_account.key"
KEY="esxi.key"
CSR="esxi.csr"
CRT="esxi.crt"
VMWARE_CRT="/etc/vmware/ssl/rui.crt"
VMWARE_KEY="/etc/vmware/ssl/rui.key"

if [ -r "$LOCALDIR/renew.cfg" ]; then
  # shellcheck source=/dev/null
  . "$LOCALDIR/renew.cfg"
fi

if [ -r "$CONFDIR/renew.cfg" ]; then
  # shellcheck source=/dev/null
  . "$CONFDIR/renew.cfg"
fi

log() {
   echo "$@"
   logger -p daemon.info -t "$0" "$@"
}

log_error() {
   echo "$@" >&2
   logger -p daemon.err -t "$0" "$@"
}

reset_ssl() {
  for s in /etc/init.d/*; do if $s | grep ssl_reset > /dev/null; then $s ssl_reset; fi; done
}

log "Starting certificate renewal.";

# Preparation steps
case "$DOMAIN" in
  *.*) ;;
  *)
    log_error "Error: Hostname ${DOMAIN} is no FQDN."
    exit 1
    ;;
esac

# Add a cronjob for auto renewal. The script is run once a week on Sunday at 00:00
if ! grep -q "$LOCALDIR/$LOCALSCRIPT" /var/spool/cron/crontabs/root; then
  kill -sighup "$(pidof crond)" 2>/dev/null
  echo "0    0    *   *   0   /bin/sh $LOCALDIR/$LOCALSCRIPT" >> /var/spool/cron/crontabs/root
  crond
fi

# Check issuer and expiration date of existing cert
if [ -e "$VMWARE_CRT" ]; then
  # If the cert is issued for a different hostname, request a new one
  SAN=$(openssl x509 -in "$VMWARE_CRT" -text -noout | grep DNS: | sed 's/DNS://g' | xargs)
  if [ "$SAN" != "$DOMAIN" ] ; then
    log "Existing cert issued for ${SAN} but current domain name is ${DOMAIN}. Requesting a new one!"
  # If the cert chains up to the configured CA bundle, check its expiration date, otherwise request a new one.
  # rui.crt holds the full chain as returned by the ACME server, so it also supplies the intermediates.
  elif openssl verify -CAfile "$SSL_CERT_FILE" -untrusted "$VMWARE_CRT" "$VMWARE_CRT" > /dev/null 2>&1; then
    CERT_VALID=$(openssl x509 -enddate -noout -in "$VMWARE_CRT" | cut -d= -f2-)
    log "Existing ACME cert valid until: ${CERT_VALID}"
    if openssl x509 -checkend $((RENEW_DAYS * 86400)) -noout -in "$VMWARE_CRT" > /dev/null; then
      log "=> Longer than ${RENEW_DAYS} days. Aborting."
      exit 0
    else
      log "=> Less than ${RENEW_DAYS} days. Renewing!"
    fi
  else
    log "Existing cert for ${DOMAIN} not issued by the configured ACME CA. Requesting a new one!"
  fi
fi

cd "$LOCALDIR" || exit 1
mkdir -p "$ACMEDIR"

# Route /.well-known/acme-challenge to port 8120
if ! grep -q "acme-challenge" /etc/vmware/rhttpproxy/endpoints.conf; then
  echo "/.well-known/acme-challenge local 8120 redirect allow" >> /etc/vmware/rhttpproxy/endpoints.conf
  /etc/init.d/rhttpproxy restart
fi

# Cert Request
[ ! -r "$ACCOUNTKEY" ] && openssl genrsa 4096 > "$ACCOUNTKEY"

openssl genrsa -out "$KEY" 4096
# Put the hostname in subjectAltName as well as CN: some ACME CAs only look at SANs.
# A generated config (rather than -addext) keeps this working with OpenSSL 1.0.x.
printf '[req]\ndistinguished_name=dn\nreq_extensions=ext\nprompt=no\n[dn]\nCN=%s\n[ext]\nsubjectAltName=DNS:%s\n' \
  "$DOMAIN" "$DOMAIN" > csr.cnf
openssl req -new -sha256 -key "$KEY" -config csr.cnf > "$CSR"
chmod 0400 "$ACCOUNTKEY" "$KEY"

# Start HTTP server on port 8120 for HTTP validation
esxcli network firewall ruleset set -e true -r httpClient
python -m "http.server" 8120 &
HTTP_SERVER_PID=$!

# Retrieve the certificate
export SSL_CERT_FILE
CERT=$(python ./acme_tiny.py --account-key "$ACCOUNTKEY" --csr "$CSR" --acme-dir "$ACMEDIR" --directory-url "$DIRECTORY_URL")

kill -9 "$HTTP_SERVER_PID"

# If an error occurred during certificate issuance, $CERT will be empty
if [ -n "$CERT" ] ; then
  echo "$CERT" > "$CRT"
  # Provide the certificate to ESXi
  cp -p "$LOCALDIR/$KEY" "$VMWARE_KEY"
  cp -p "$LOCALDIR/$CRT" "$VMWARE_CRT"
  log "Success: Obtained and installed a certificate from the ACME CA."
  reset_ssl
  exit 0
fi

if [ "$REGENERATE_CERT" = true ]; then
  log_error "Error: No cert obtained from the ACME CA. Generating a self-signed certificate."
  /sbin/generate-certificates
  reset_ssl
else
  log_error "Error: No cert obtained from the ACME CA. Keeping the existing certificate."
fi
exit 1
