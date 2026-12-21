#!/usr/bin/env python3
# acme-tiny: https://github.com/diafygi/acme-tiny
#
# The MIT License (MIT)
#
# Copyright (c) 2015 Daniel Roesler
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# Vendored from acme-tiny 5.0.1 (commit 1858f68, 2021-09-11), plus the upstream
# fixes from fdb36b2/e6f0933 (accounts without "contact") and f0a2fbc (OpenSSL
# 4.0 key output). Extended for acme-esxi (changes released under the GNU GPLv3 License):
#   - DNS-01 challenges through acme_esxi_dns providers (hook, acme-dns, RFC 2136)
#   - External Account Binding (RFC 8555 section 7.3.4)
#   - ACME profiles and ARI "replaces" (RFC 9773) in new orders
#   - Timeouts on every HTTP request
#   - TLS verified against $SSL_CERT_FILE only, TLS 1.2+, https:// directory URLs only
#   - Secrets redacted from all output
# Secrets (EAB HMAC key, DNS credentials) are read from the environment, never argv.
import argparse, subprocess, json, os, sys, base64, binascii, time, hashlib, hmac, re, textwrap, logging, ssl
try:
    from urllib.request import urlopen, Request # Python 3
except ImportError: # pragma: no cover
    from urllib2 import urlopen, Request # Python 2

DEFAULT_CA = "https://acme-v02.api.letsencrypt.org" # DEPRECATED! USE DEFAULT_DIRECTORY_URL INSTEAD
DEFAULT_DIRECTORY_URL = "https://acme-v02.api.letsencrypt.org/directory"
HTTP_TIMEOUT = 60

REDACTED_SETTINGS = ("EAB_HMAC_KEY", "ACMEDNS_PASSWORD", "RFC2136_TSIG_SECRET")

def redact(text, env=None):
    """Replace the values of secret settings in text."""
    env = os.environ if env is None else env
    for name in REDACTED_SETTINGS:
        value = env.get(name) or ""
        if len(value) < 4:  # too short to tell apart from ordinary text
            continue
        # Copy the text around each match; the secret itself never reaches the output.
        marker, parts, start = "[redacted {0}]".format(name), [], 0
        index = text.find(value)
        while index >= 0:
            parts.extend((text[start:index], marker))
            start = index + len(value)
            index = text.find(value, start)
        parts.append(text[start:])
        text = "".join(parts)
    return text

class RedactingFilter(logging.Filter):
    def filter(self, record):
        record.msg, record.args = redact(record.getMessage()), ()
        return True

def tls_context():
    """Verify servers against $SSL_CERT_FILE only (when set), with TLS 1.2 or later."""
    ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE") or None)
    if hasattr(ssl, "TLSVersion"):  # Python 3.7+
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2  # novermin (guarded by hasattr)
    else:
        ctx.options |= ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    return ctx

LOGGER = logging.getLogger(__name__)
LOGGER.addHandler(logging.StreamHandler())
LOGGER.addFilter(RedactingFilter())
LOGGER.setLevel(logging.INFO)

def get_crt(account_key, csr, acme_dir, log=LOGGER, CA=DEFAULT_CA, disable_check=False, directory_url=DEFAULT_DIRECTORY_URL, contact=None, check_port=None,
            challenge_type="http-01", dns_provider=None, dns_wait=0, eab_kid=None, eab_hmac_key=None, profile=None, replaces=None):
    directory, acct_headers, alg, jwk = None, None, None, None # global variables
    ctx = tls_context()

    # helper functions - base64 encode for jose spec
    def _b64(b):
        return base64.urlsafe_b64encode(b).decode('utf8').replace("=", "")

    # helper function - run external commands
    def _cmd(cmd_list, stdin=None, cmd_input=None, err_msg="Command Line Error"):
        proc = subprocess.Popen(cmd_list, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = proc.communicate(cmd_input)
        if proc.returncode != 0:
            raise IOError("{0}\n{1}".format(err_msg, err))
        return out

    # helper function - make request and automatically parse json response
    def _do_request(url, data=None, err_msg="Error", depth=0):
        # Plain http only for the HTTP-01 self-check against this host; never for the CA.
        if not url.startswith("https://") and "/.well-known/acme-challenge/" not in url:
            raise ValueError("{0}: refusing non-https URL {1}".format(err_msg, url))
        try:
            resp = urlopen(Request(url, data=data, headers={"Content-Type": "application/jose+json", "User-Agent": "acme-esxi (acme-tiny)"}), timeout=HTTP_TIMEOUT,
                           context=ctx if url.startswith("https://") else None)
            resp_data, code, headers = resp.read().decode("utf8"), resp.getcode(), resp.headers
        except IOError as e:
            resp_data = e.read().decode("utf8") if hasattr(e, "read") else str(e)
            code, headers = getattr(e, "code", None), {}
        try:
            resp_data = json.loads(resp_data) # try to parse json results
        except ValueError:
            pass # ignore json parsing errors
        if depth < 100 and code == 400 and isinstance(resp_data, dict) and resp_data.get('type') == "urn:ietf:params:acme:error:badNonce":
            raise IndexError(resp_data) # allow 100 retrys for bad nonces
        if code not in [200, 201, 204]:
            raise ValueError("{0}:\nUrl: {1}\nData: {2}\nResponse Code: {3}\nResponse: {4}".format(err_msg, url, data, code, resp_data))
        return resp_data, code, headers

    # helper function - make signed requests
    def _send_signed_request(url, payload, err_msg, depth=0):
        payload64 = "" if payload is None else _b64(json.dumps(payload).encode('utf8'))
        new_nonce = _do_request(directory['newNonce'])[2]['Replay-Nonce']
        protected = {"url": url, "alg": alg, "nonce": new_nonce}
        protected.update({"jwk": jwk} if acct_headers is None else {"kid": acct_headers['Location']})
        protected64 = _b64(json.dumps(protected).encode('utf8'))
        protected_input = "{0}.{1}".format(protected64, payload64).encode('utf8')
        out = _cmd(["openssl", "dgst", "-sha256", "-sign", account_key], stdin=subprocess.PIPE, cmd_input=protected_input, err_msg="OpenSSL Error")
        data = json.dumps({"protected": protected64, "payload": payload64, "signature": _b64(out)})
        try:
            return _do_request(url, data=data.encode('utf8'), err_msg=err_msg, depth=depth)
        except IndexError: # retry bad nonces (they raise IndexError)
            return _send_signed_request(url, payload, err_msg, depth=(depth + 1))

    # helper function - poll until complete
    def _poll_until_not(url, pending_statuses, err_msg):
        result, t0 = None, time.time()
        while result is None or result['status'] in pending_statuses:
            assert (time.time() - t0 < 3600), "Polling timeout" # 1 hour timeout
            time.sleep(0 if result is None else 2)
            result, _, _ = _send_signed_request(url, None, err_msg)
        return result

    # helper function - External Account Binding JWS over the account key (RFC 8555 7.3.4)
    def _eab(new_account_url):
        key = eab_hmac_key.strip().replace("+", "-").replace("/", "_").rstrip("=")
        try:
            mac_key = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
        except (binascii.Error, ValueError):
            raise ValueError("EAB_HMAC_KEY is not valid base64url")
        protected64 = _b64(json.dumps({"alg": "HS256", "kid": eab_kid, "url": new_account_url}).encode('utf8'))
        payload64 = _b64(json.dumps(jwk).encode('utf8'))
        signature = hmac.new(mac_key, "{0}.{1}".format(protected64, payload64).encode('utf8'), hashlib.sha256).digest()
        return {"protected": protected64, "payload": payload64, "signature": _b64(signature)}

    # parse account key to get public key
    log.info("Parsing account key...")
    out = _cmd(["openssl", "rsa", "-in", account_key, "-noout", "-text"], err_msg="OpenSSL Error")
    pub_pattern = r"modulus:[\s]*(?:00:)?([a-f0-9\:\s]+?)\npublicExponent: ([0-9]+)"
    pub_hex, pub_exp = re.search(pub_pattern, out.decode('utf8'), re.MULTILINE|re.DOTALL).groups()
    pub_exp = "{0:x}".format(int(pub_exp))
    pub_exp = "0{0}".format(pub_exp) if len(pub_exp) % 2 else pub_exp
    alg, jwk = "RS256", {
        "e": _b64(binascii.unhexlify(pub_exp.encode("utf-8"))),
        "kty": "RSA",
        "n": _b64(binascii.unhexlify(re.sub(r"(\s|:)", "", pub_hex).encode("utf-8"))),
    }
    accountkey_json = json.dumps(jwk, sort_keys=True, separators=(',', ':'))
    thumbprint = _b64(hashlib.sha256(accountkey_json.encode('utf8')).digest())

    # find domains
    log.info("Parsing CSR...")
    out = _cmd(["openssl", "req", "-in", csr, "-noout", "-text"], err_msg="Error loading {0}".format(csr))
    domains = set([])
    common_name = re.search(r"Subject:.*? CN\s?=\s?([^\s,;/]+)", out.decode('utf8'))
    if common_name is not None:
        domains.add(common_name.group(1))
    subject_alt_names = re.search(r"X509v3 Subject Alternative Name: (?:critical)?\n +([^\n]+)\n", out.decode('utf8'), re.MULTILINE|re.DOTALL)
    if subject_alt_names is not None:
        for san in subject_alt_names.group(1).split(", "):
            if san.startswith("DNS:"):
                domains.add(san[4:])
    log.info(u"Found domains: {0}".format(", ".join(sorted(domains))))

    # get the ACME directory of urls
    log.info("Getting directory...")
    directory_url = CA + "/directory" if CA != DEFAULT_CA else directory_url # backwards compatibility with deprecated CA kwarg
    if not directory_url.startswith("https://"):
        raise ValueError("refusing to use {0}: the ACME directory URL must be https://".format(directory_url))
    directory, _, _ = _do_request(directory_url, err_msg="Error getting directory")
    log.info("Directory found!")
    meta = directory.get("meta", {})
    if profile is not None:
        offered = meta.get("profiles", {})
        if profile not in offered:
            raise ValueError("The CA does not offer profile {0!r}. Offered: {1}".format(profile, ", ".join(sorted(offered)) or "none"))
    if meta.get("externalAccountRequired") and not eab_kid:
        raise ValueError("The CA requires External Account Binding: set EAB_KID and EAB_HMAC_KEY")

    # create account, update contact details (if any), and set the global key identifier
    log.info("Registering account...")
    reg_payload = {"termsOfServiceAgreed": True} if contact is None else {"termsOfServiceAgreed": True, "contact": contact}
    if eab_kid:
        reg_payload["externalAccountBinding"] = _eab(directory['newAccount'])
    account, code, acct_headers = _send_signed_request(directory['newAccount'], reg_payload, "Error registering")
    log.info("{0} Account ID: {1}".format("Registered!" if code == 201 else "Already registered!", acct_headers['Location']))
    if contact is not None:
        account, _, _ = _send_signed_request(acct_headers['Location'], {"contact": contact}, "Error updating contact details")
        log.info("Updated contact details:\n{0}".format("\n".join(account.get('contact') or [])))

    # create a new order
    log.info("Creating new order...")
    order_payload = {"identifiers": [{"type": "dns", "value": d} for d in sorted(domains)]}
    if profile is not None:
        order_payload["profile"] = profile
    if replaces is not None and "renewalInfo" in directory:
        try:
            order, _, order_headers = _send_signed_request(directory['newOrder'], dict(order_payload, replaces=replaces), "Error creating new order")
            log.info("Order created (replaces {0})!".format(replaces))
        except ValueError as e:
            # RFC 9773: a client may retry without "replaces", e.g. after alreadyReplaced
            log.info("CA refused 'replaces' ({0}); retrying without it...".format(str(e).splitlines()[-1][:200]))
            order, _, order_headers = _send_signed_request(directory['newOrder'], order_payload, "Error creating new order")
            log.info("Order created!")
    else:
        order, _, order_headers = _send_signed_request(directory['newOrder'], order_payload, "Error creating new order")
        log.info("Order created!")

    # get the authorizations that need to be completed
    pending = []
    for auth_url in order['authorizations']:
        authorization, _, _ = _send_signed_request(auth_url, None, "Error getting challenges")
        domain = authorization['identifier']['value']

        # skip if already valid
        if authorization['status'] == "valid":
            log.info("Already verified: {0}, skipping...".format(domain))
            continue
        log.info("Verifying {0}...".format(domain))
        matching = [c for c in authorization['challenges'] if c['type'] == challenge_type]
        if not matching:
            raise ValueError("The CA offers no {0} challenge for {1}".format(challenge_type, domain))
        challenge = matching[0]
        token = re.sub(r"[^A-Za-z0-9_\-]", "_", challenge['token'])
        keyauthorization = "{0}.{1}".format(token, thumbprint)
        pending.append((auth_url, domain, challenge, token, keyauthorization))

    published = [] # (fqdn, value) of DNS records to clean up, or paths of http files
    try:
        # publish every challenge first, then check, then answer
        for auth_url, domain, challenge, token, keyauthorization in pending:
            if challenge_type == "dns-01":
                fqdn = "_acme-challenge." + (domain[2:] if domain.startswith("*.") else domain)
                value = _b64(hashlib.sha256(keyauthorization.encode('utf8')).digest())
                log.info("Publishing TXT record for {0}...".format(fqdn))
                dns_provider.add(fqdn, value)
                published.append(("dns", fqdn, value))
            else:
                wellknown_path = os.path.join(acme_dir, token)
                with open(wellknown_path, "w") as wellknown_file:
                    wellknown_file.write(keyauthorization)
                published.append(("http", wellknown_path, None))
                # check that the file is in place
                try:
                    wellknown_url = "http://{0}{1}/.well-known/acme-challenge/{2}".format(domain, "" if check_port is None else ":{0}".format(check_port), token)
                    assert (disable_check or _do_request(wellknown_url)[0] == keyauthorization)
                except (AssertionError, ValueError) as e:
                    raise ValueError("Wrote file to {0}, but couldn't download {1}: {2}".format(wellknown_path, wellknown_url, e))

        if challenge_type == "dns-01" and published:
            for _, fqdn, value in published:
                dns_provider.wait(fqdn, value, 120)
            if dns_wait:
                log.info("Waiting {0}s for DNS propagation...".format(dns_wait))
                time.sleep(dns_wait)

        for auth_url, domain, challenge, token, keyauthorization in pending:
            # say the challenge is done
            _send_signed_request(challenge['url'], {}, "Error submitting challenges: {0}".format(domain))
            authorization = _poll_until_not(auth_url, ["pending"], "Error checking challenge status for {0}".format(domain))
            if authorization['status'] != "valid":
                raise ValueError("Challenge did not pass for {0}: {1}".format(domain, authorization))
            log.info("{0} verified!".format(domain))
    finally:
        for kind, where, value in published:
            try:
                if kind == "dns":
                    dns_provider.remove(where, value)
                else:
                    os.remove(where)
            except Exception as e: # cleanup must not hide the real error
                log.info("Warning: could not clean up challenge {0}: {1}".format(where, e))

    # finalize the order with the csr
    log.info("Signing certificate...")
    csr_der = _cmd(["openssl", "req", "-in", csr, "-outform", "DER"], err_msg="DER Export Error")
    _send_signed_request(order['finalize'], {"csr": _b64(csr_der)}, "Error finalizing order")

    # poll the order to monitor when it's done
    order = _poll_until_not(order_headers['Location'], ["pending", "processing"], "Error checking order status")
    if order['status'] != "valid":
        raise ValueError("Order failed: {0}".format(order))

    # download the certificate
    certificate_pem, _, _ = _send_signed_request(order['certificate'], None, "Certificate download failed")
    log.info("Certificate signed!")
    return certificate_pem

def main(argv=None):
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=textwrap.dedent("""\
            This script automates the process of getting a signed TLS certificate from Let's Encrypt using the ACME protocol.
            It will need to be run on your server and have access to your private account key, so PLEASE READ THROUGH IT!

            Example Usage: python acme_tiny.py --account-key ./account.key --csr ./domain.csr --acme-dir /usr/share/nginx/html/.well-known/acme-challenge/ > signed_chain.crt
            """)
    )
    parser.add_argument("--account-key", required=True, help="path to your Let's Encrypt account private key")
    parser.add_argument("--csr", required=True, help="path to your certificate signing request")
    parser.add_argument("--acme-dir", default=None, help="path to the .well-known/acme-challenge/ directory (http-01)")
    parser.add_argument("--quiet", action="store_const", const=logging.ERROR, help="suppress output except for errors")
    parser.add_argument("--disable-check", default=False, action="store_true", help="disable checking if the challenge file is hosted correctly before telling the CA")
    parser.add_argument("--directory-url", default=DEFAULT_DIRECTORY_URL, help="certificate authority directory url, default is Let's Encrypt")
    parser.add_argument("--ca", default=DEFAULT_CA, help="DEPRECATED! USE --directory-url INSTEAD!")
    parser.add_argument("--contact", metavar="CONTACT", default=None, nargs="*", help="Contact details (e.g. mailto:aaa@bbb.com) for your account-key")
    parser.add_argument("--check-port", metavar="PORT", default=None, help="what port to use when self-checking the challenge file, default is port 80")
    parser.add_argument("--challenge", choices=["http-01", "dns-01"], default="http-01", help="challenge type; dns-01 uses DNS_PROVIDER and related environment variables")
    parser.add_argument("--dns-wait", type=int, default=0, help="extra seconds to wait after publishing DNS records")
    parser.add_argument("--eab-kid", default=None, help="External Account Binding key id (HMAC key in $EAB_HMAC_KEY)")
    parser.add_argument("--profile", default=None, help="ACME profile to request, e.g. tlsserver")
    parser.add_argument("--replaces", default=None, help="ARI CertID of the certificate this order replaces")

    args = parser.parse_args(argv)
    LOGGER.setLevel(args.quiet or LOGGER.level)
    if args.challenge == "http-01" and not args.acme_dir:
        parser.error("--acme-dir is required for http-01")
    dns_provider = None
    if args.challenge == "dns-01":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import acme_esxi_dns
        try:
            dns_provider = acme_esxi_dns.provider_from_env()
        except acme_esxi_dns.DnsError as e:
            parser.error(str(e))
    eab_hmac_key = os.environ.get("EAB_HMAC_KEY") or None
    if args.eab_kid and not eab_hmac_key:
        parser.error("--eab-kid needs the HMAC key in $EAB_HMAC_KEY")
    try:
        signed_crt = get_crt(args.account_key, args.csr, args.acme_dir, log=LOGGER, CA=args.ca, disable_check=args.disable_check, directory_url=args.directory_url, contact=args.contact, check_port=args.check_port,
                             challenge_type=args.challenge, dns_provider=dns_provider, dns_wait=args.dns_wait, eab_kid=args.eab_kid, eab_hmac_key=eab_hmac_key, profile=args.profile, replaces=args.replaces)
    except Exception as e: # one readable line for syslog rather than a traceback
        LOGGER.error("Error: {0}".format(e))
        sys.exit(1)
    sys.stdout.write(signed_crt)

if __name__ == "__main__": # pragma: no cover
    main(sys.argv[1:])
