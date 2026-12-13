#!/bin/sh
# Swarm job "ui-cert": issue the UI's TLS certificate from the local step-ca
# unless the current one is still good. Runs in the step-ca image, on the
# CA's node, with the CA's files mounted read-only at /home/step.
set -eu
log() { echo "ui-cert: $*" >&2; }
export STEPPATH=/tmp/step       # the CA's own directory is read-only here
root=/home/step/certs/root_ca.crt
ca=https://127.0.0.1:${CA_PORT:-9000}
tls=/tls

i=0
until [ -s "$root" ] && step ca health --ca-url "$ca" --root "$root" >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 100 ] || { log "step-ca is not answering at $ca"; exit 1; }
  sleep 3
done

if [ -s "$tls/ui.crt" ] && [ -s "$tls/ui.key" ]; then
  rc=0; step certificate needs-renewal --expires-in 1h "$tls/ui.crt" >/dev/null 2>&1 || rc=$?
  [ "$rc" = 1 ] && { log "current certificate is still good"; exit 0; }
fi

log "issuing a certificate for $UI_FQDN"
step ca certificate --ca-url "$ca" --root "$root" \
  --provisioner "${CA_PROVISIONER:-admin}" \
  --provisioner-password-file /run/secrets/step_ca_provisioner_password \
  --not-after 2160h --force \
  "$UI_FQDN" "$tls/ui.crt.new" "$tls/ui.key.new"
cp "$root" "$tls/root_ca.crt"
mv "$tls/ui.key.new" "$tls/ui.key"
mv "$tls/ui.crt.new" "$tls/ui.crt"
chown 1000:1000 "$tls" "$tls/ui.crt" "$tls/ui.key" "$tls/root_ca.crt"
chmod 700 "$tls"; chmod 600 "$tls/ui.key"
