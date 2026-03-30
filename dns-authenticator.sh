#!/bin/sh
#
# TrueNAS CORE - RFC 2136 DNS-01 Authenticator for Step-CA
#
# Manages _acme-challenge TXT records in BIND9 via nsupdate + TSIG.
# Register this script as a custom DNS authenticator in:
#   System > ACME DNS > Add > Authenticator: Custom ACME DNS App
#
# TrueNAS calls this script as:
#   dns-authenticator.sh "set"   <domain> <_acme-challenge.domain> <token>
#   dns-authenticator.sh "unset" <domain> <_acme-challenge.domain> <token>
#
# Permissions: chmod 700 (script contains TSIG secret)
#

# ============================================================
# CONFIGURATION — fill in before use
# ============================================================

# BIND9 server address (IP preferred to avoid bootstrap DNS issues)
DNS_SERVER=""

# TSIG key name — must match the key{} block in named.conf
TSIG_KEY_NAME=""

# TSIG algorithm — must match named.conf
# Options: hmac-md5 | hmac-sha1 | hmac-sha256 | hmac-sha384 | hmac-sha512
TSIG_ALGORITHM="hmac-sha256"

# TSIG key secret — base64-encoded value from named.conf key{} block
TSIG_KEY_SECRET=""

# TXT record TTL in seconds (low value so cleanup propagates quickly)
TTL=60

# ============================================================

ACTION="$1"       # "set" or "unset"
DOMAIN="$2"       # e.g. example.com
CHALLENGE="$3"    # e.g. _acme-challenge.example.com
TOKEN="$4"        # ACME validation string

# Ensure the challenge FQDN ends with a dot (absolute name for nsupdate)
case "$CHALLENGE" in
    *.) ;;
    *)  CHALLENGE="${CHALLENGE}." ;;
esac

# Validate required configuration
if [ -z "$DNS_SERVER" ] || [ -z "$TSIG_KEY_NAME" ] || [ -z "$TSIG_KEY_SECRET" ]; then
    echo "ERROR: DNS_SERVER, TSIG_KEY_NAME, and TSIG_KEY_SECRET must all be set." >&2
    exit 1
fi

# Validate required arguments
if [ -z "$ACTION" ] || [ -z "$CHALLENGE" ] || [ -z "$TOKEN" ]; then
    echo "Usage: $0 {set|unset} <domain> <_acme-challenge.domain> <token>" >&2
    exit 1
fi

NSUPDATE_KEY="${TSIG_ALGORITHM}:${TSIG_KEY_NAME}:${TSIG_KEY_SECRET}"

case "$ACTION" in
    set)
        nsupdate -y "$NSUPDATE_KEY" <<EOF
server ${DNS_SERVER}
update add ${CHALLENGE} ${TTL} TXT "${TOKEN}"
send
EOF
        STATUS=$?
        if [ $STATUS -ne 0 ]; then
            echo "ERROR: nsupdate failed to add TXT record for ${CHALLENGE}" >&2
            exit $STATUS
        fi
        ;;

    unset)
        nsupdate -y "$NSUPDATE_KEY" <<EOF
server ${DNS_SERVER}
update delete ${CHALLENGE} TXT "${TOKEN}"
send
EOF
        STATUS=$?
        if [ $STATUS -ne 0 ]; then
            echo "ERROR: nsupdate failed to delete TXT record for ${CHALLENGE}" >&2
            exit $STATUS
        fi
        ;;

    *)
        echo "ERROR: Unknown action '${ACTION}'. Expected 'set' or 'unset'." >&2
        exit 1
        ;;
esac

exit 0
