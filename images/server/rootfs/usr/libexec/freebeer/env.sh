# Sourced by the FreeBeer service scripts.
: "${FREEBEER_DOMAIN:?FREEBEER_DOMAIN must be set, e.g. example.lan}"
: "${FREEBEER_FQDN:?FREEBEER_FQDN must be set to the name clients use for this server}"
FREEBEER_REALM=${FREEBEER_REALM:-$(printf %s "$FREEBEER_DOMAIN" | tr '[:lower:]' '[:upper:]')}
FREEBEER_BASE_DN=${FREEBEER_BASE_DN:-dc=$(printf %s "$FREEBEER_DOMAIN" | sed 's/\./,dc=/g')}
FREEBEER_MASTER_PASSWORD_FILE=${FREEBEER_MASTER_PASSWORD_FILE:-/run/secrets/freebeer_master_password}
LDAP_KEYTAB=/var/lib/openldap/ldap.keytab
KDC_DIR=/var/lib/krb5kdc
log() { echo "freebeer: $*" >&2; }
# ldapi <ldap tool> <args>: run as root over the ldapi socket (SASL EXTERNAL).
# Options must come first: musl stops option parsing at the first operand.
ldapi() { tool=$1; shift; "$tool" -Q -Y EXTERNAL -H ldapi:/// "$@"; }
