#!/bin/sh
# First start: create the CA (root + intermediate, ACME/SSH provisioners) in
# $STEPPATH. Every start: run step-ca with the password from the secret.
set -eu
log() { echo "step-ca-entrypoint: $*" >&2; }

: "${STEP_CA_NAME:?STEP_CA_NAME must be set}"
: "${STEP_CA_DNS:?STEP_CA_DNS must be set (comma-separated names and IPs)}"
password_file=${STEP_CA_PASSWORD_FILE:-/run/secrets/step_ca_password}
provisioner_password_file=${STEP_CA_PROVISIONER_PASSWORD_FILE:-/run/secrets/step_ca_provisioner_password}
config="$STEPPATH/config/ca.json"

[ -s "$password_file" ] || { log "missing CA password in $password_file"; exit 1; }

if [ ! -f "$config" ]; then
  [ -s "$provisioner_password_file" ] || {
    log "first start needs the provisioner password in $provisioner_password_file"; exit 1; }
  log "initialising CA \"$STEP_CA_NAME\""
  set -- --deployment-type standalone --name "$STEP_CA_NAME" \
    --address ":$STEP_CA_PORT" --provisioner "$STEP_CA_PROVISIONER" \
    --password-file "$password_file" \
    --provisioner-password-file "$provisioner_password_file"
  old_ifs=$IFS; IFS=,
  for name in $STEP_CA_DNS; do set -- "$@" --dns "$name"; done
  IFS=$old_ifs
  [ "$STEP_CA_ACME" = 1 ] && set -- "$@" --acme
  [ "$STEP_CA_SSH" = 1 ] && set -- "$@" --ssh
  step ca init "$@" >/dev/null
  log "root fingerprint: $(step certificate fingerprint "$STEPPATH/certs/root_ca.crt")"
fi

# Lifetimes for the admin provisioner (step-ca's default maximum is 24h).
step ca provisioner update "$STEP_CA_PROVISIONER" --ca-config "$config" \
  --x509-max-dur "$STEP_CA_MAX_CERT_DURATION" --x509-default-dur 24h >/dev/null

exec step-ca --password-file "$password_file" "$config"
