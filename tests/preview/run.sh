#!/bin/sh
# Local preview of freebeer-ui against a throwaway FreeBeer server:
#   tests/preview/run.sh        start (about 4 minutes), then open the URL shown
#   tests/preview/run.sh ui     rebuild and restart only the UI (after code edits)
#   tests/preview/run.sh stop   remove everything
#
# The server and UI run in an isolated network namespace, like the tests.
# Only the UI is published, on 127.0.0.1:8080, through a Unix-socket bridge;
# nothing else (Kerberos, LDAP) is reachable from the host or the LAN.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../.." && pwd)
port=${PORT:-8080}
names="fb-preview-ui fb-preview-in fb-preview-out"

stop() {
  docker rm -f -v $names fb-net fb-ctl fb-idm1 fb-cli >/dev/null 2>&1 || true
  docker volume rm fb-openldap fb-krb5kdc fb-preview-sock >/dev/null 2>&1 || true
}
if [ "${1:-}" = stop ]; then stop; echo "preview removed"; exit 0; fi

if [ "${1:-}" = ui ]; then
  docker rm -f fb-preview-ui >/dev/null 2>&1 || true
else
  stop
  echo "### server: tests/image/run.sh (kept running)"
  KEEP=1 "$project/tests/image/run.sh" | grep -E '^###|^ok|FAIL' | tail -3
fi

echo "### freebeer-ui (development mode: plain HTTP inside the namespace)"
docker build --network host -q -t freebeer-ui "$project/images/ui" >/dev/null
printf 'FROM alpine:3.24\nRUN apk add --no-cache socat\n' |
  docker build --network host -q -t freebeer-preview-bridge - >/dev/null
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
docker exec fb-idm1 cat /etc/krb5.conf > "$work/krb5.conf"
docker run -d --name fb-preview-ui --network container:fb-net \
  -v "$work/krb5.conf:/etc/krb5.conf:ro" \
  -e FREEBEER_REALM=EXAMPLE.LAN -e FREEBEER_DOMAIN=example.lan \
  -e FREEBEER_BASE_DN=dc=example,dc=lan -e FREEBEER_LDAP_URI=ldap://idm1.example.lan \
  -e FREEBEER_KADMIN_SERVER=idm1.example.lan -e FREEBEER_CA_URL=https://ca.example.lan:9000 \
  -e FREEBEER_UI_INSECURE_HTTP=1 -e FREEBEER_UI_BIND=127.0.0.1:8080 \
  freebeer-ui >/dev/null

# namespace side: socket -> UI; host side: 127.0.0.1:$port -> socket
if [ "${1:-}" != ui ]; then
docker volume create fb-preview-sock >/dev/null
docker run -d --name fb-preview-in --network container:fb-net -v fb-preview-sock:/s \
  freebeer-preview-bridge socat UNIX-LISTEN:/s/ui.sock,fork,unlink-early TCP:127.0.0.1:8080 >/dev/null
docker run -d --name fb-preview-out --network host -v fb-preview-sock:/s \
  freebeer-preview-bridge socat TCP-LISTEN:"$port",bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/s/ui.sock >/dev/null

# reset alice/admin to its seed state (first password, must be changed)
docker exec fb-idm1 sh -c 'kadmin.local -q "cpw -pw change-me-alice-admin alice/admin" && kadmin.local -q "modprinc +needchange alice/admin"' >/dev/null 2>&1
fi
i=0; until curl -fsS "http://127.0.0.1:$port/healthz" >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "FAIL: UI not answering"; docker logs fb-preview-ui 2>&1 | tail; exit 1; }
  sleep 1
done
cat <<MSG
### preview ready: http://127.0.0.1:$port/
  administrator  alice/admin   change-me-alice-admin  (you will be asked to change it)
  self-service   alice         Test-Pass-12345
  stop with      tests/preview/run.sh stop
MSG
