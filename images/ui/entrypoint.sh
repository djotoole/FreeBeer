#!/bin/sh
# Serve freebeer-ui with gunicorn over TLS, renewing the certificate from
# step-ca in the background (gunicorn reloads it on SIGHUP).
set -eu
tls=/var/lib/freebeer-ui/tls
set -- --workers 1 --threads 8 --bind "$FREEBEER_UI_BIND" \
  --access-logfile - --error-logfile - --forwarded-allow-ips '' \
  --graceful-timeout 10

if [ "${FREEBEER_UI_INSECURE_HTTP:-0}" = 1 ]; then
  echo "freebeer-ui: WARNING plain HTTP, for development only" >&2
else
  for f in ui.crt ui.key root_ca.crt; do
    [ -s "$tls/$f" ] || { echo "freebeer-ui: missing $tls/$f" >&2; exit 1; }
  done
  if [ -n "${FREEBEER_CA_URL:-}" ]; then
    # renews at two thirds of the lifetime; HUP makes gunicorn reload it
    step ca renew --daemon --ca-url "$FREEBEER_CA_URL" --root "$tls/root_ca.crt" \
      --exec "kill -HUP 1" "$tls/ui.crt" "$tls/ui.key" &
  fi
  set -- "$@" --certfile "$tls/ui.crt" --keyfile "$tls/ui.key"
fi
exec gunicorn "$@" freebeer_ui.app:app
