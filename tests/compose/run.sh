#!/bin/sh
# Test swarm/compose.yml with swarm/render.sh and swarm/deploy.sh on a
# throwaway one-node swarm (the Swarm test's node image, no Ansible deploy):
#   tests/compose/run.sh          build, deploy, check, clean up
#   KEEP=1 tests/compose/run.sh   leave the containers running
set -eu
here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
names="cp-net cp-ctl cp-pi1"
cleanup() {
  if [ "${KEEP:-}" = 1 ]; then echo "kept containers"; return; fi
  docker rm -f -v $names >/dev/null 2>&1 || true
  docker run --rm -v "$work:/w" alpine:edge rm -rf /w/out >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; docker exec cp-pi1 docker service ls 2>/dev/null || true; exit 1; }
ok() { echo "ok   $*"; }

mkdir -p "$work/inv" "$work/out"
cp "$project/tests/swarm/hosts.yml" "$work/inv/"
cp -r "$project/inventory/group_vars" "$work/inv/"

echo "### build images"
docker build --network host -q -t identity-test "$project/tests/container" >/dev/null
docker build --network host -q -t freebeer-swarm-node -f "$project/tests/swarm/Dockerfile.node" "$project/tests/swarm" >/dev/null
docker build --network host -q -f "$project/images/server/Dockerfile" -t freebeer-server "$project" >/dev/null
docker build --network host -q -t freebeer-step-ca "$project/images/step-ca" >/dev/null
docker build --network host -q -t freebeer-ui "$project/images/ui" >/dev/null

docker rm -f -v $names >/dev/null 2>&1 || true
docker run -d --init --name cp-net --network none --hostname pi1.example.lan identity-test >/dev/null
docker run -d --init --name cp-pi1 --network container:cp-net --privileged \
  -v /var/lib/docker freebeer-swarm-node >/dev/null
docker run -d --init --name cp-ctl --network container:cp-net \
  -v "$project:/work:ro" -v "$work/inv:/inv:ro" -v "$work/out:/out" identity-test >/dev/null

echo "### render configs from the inventory"
docker exec cp-ctl sh -c 'cd /work && ansible-playbook -i /inv/hosts.yml swarm/render.yml -e render_dir=/out' | tail -2
for f in slapd.conf kdc.conf krb5.conf; do [ -s "$work/out/$f" ] || fail "render: $f missing"; done
ok "render.sh renders slapd.conf, kdc.conf, krb5.conf"

echo "### one-node swarm"
docker exec cp-pi1 sh -c 'rc-service docker start >/dev/null 2>&1 || (dockerd >/var/log/dockerd.log 2>&1 &)'
i=0; until docker exec cp-pi1 docker info >/dev/null 2>&1; do
  i=$((i + 1)); [ "$i" -lt 60 ] || fail "dockerd did not start"; sleep 1; done
docker exec cp-pi1 docker swarm init --advertise-addr 127.0.0.1 >/dev/null
docker save freebeer-server:latest freebeer-step-ca:latest freebeer-ui:latest | docker exec -i cp-pi1 docker load -q >/dev/null
for l in idm1 ca ui; do docker exec cp-pi1 docker node update --label-add "freebeer.$l=true" pi1.example.lan >/dev/null; done
docker exec cp-pi1 mkdir -p /opt/freebeer
docker cp "$project/swarm" cp-pi1:/opt/freebeer/
docker exec cp-pi1 sh -c 'mkdir -p /opt/freebeer/swarm/config'
for f in slapd.conf kdc.conf krb5.conf; do docker cp "$work/out/$f" "cp-pi1:/opt/freebeer/swarm/config/$f"; done
docker exec cp-pi1 sh -c 'cd /opt/freebeer/swarm && sed "s/^IDM1_IP=.*/IDM1_IP=127.0.0.1/; s/^CA_IP=.*/CA_IP=127.0.0.1/" freebeer.env.example > freebeer.env'

echo "### deploy.sh refuses without secrets when not interactive"
docker exec cp-pi1 /opt/freebeer/swarm/deploy.sh </dev/null >/dev/null 2>&1 && fail "deployed without secrets"
ok "deploy.sh stops when a secret is missing and nobody can type it"

printf 'test-master-password-123' | docker exec -i cp-pi1 docker secret create freebeer_master_password - >/dev/null
printf 'change-me-ca-password' | docker exec -i cp-pi1 docker secret create step_ca_password - >/dev/null
printf 'change-me-provisioner-password' | docker exec -i cp-pi1 docker secret create step_ca_provisioner_password - >/dev/null

echo "### deploy.sh"
docker exec cp-pi1 /opt/freebeer/swarm/deploy.sh </dev/null | tail -1

wait_for() {  # wait_for <what> <command...>
  what=$1; shift; i=0
  until "$@" >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 120 ] || fail "$what"; sleep 3
  done
}
cid() { docker exec cp-pi1 docker ps -q -f "label=com.docker.swarm.service.name=freebeer_$1" | head -1; }
in_svc() { s=$1; shift; c=$(cid "$s"); [ -n "$c" ] && docker exec cp-pi1 docker exec "$c" "$@"; }

wait_for "idm1 never became healthy" in_svc idm1 /usr/libexec/freebeer/healthcheck
ok "idm1: slapd and the KDC answer"
wait_for "ui-cert job did not complete" sh -c \
  "docker exec cp-pi1 docker service ps freebeer_ui-cert --format '{{.CurrentState}}' | grep -q Complete"
ok "ui-cert job completed"
root=$(in_svc ca cat /home/step/certs/root_ca.crt)
printf '%s\n' "$root" > "$work/root.crt"
docker cp "$work/root.crt" cp-net:/tmp/root.crt
https() { docker exec cp-net curl -sf --resolve id.example.lan:8443:127.0.0.1 --cacert /tmp/root.crt "https://id.example.lan:8443$1"; }
wait_for "UI does not answer over HTTPS" https /healthz
ok "UI serves HTTPS with a certificate from the stack's CA"
https /login | grep -q 'Sign in' || fail "login page"
ok "login page renders"
in_svc ui getent hosts idm1.example.lan ca.example.lan | grep -c 127.0.0.1 | grep -qx 2 \
  || fail "UI cannot resolve the server names"
ok "UI resolves idm1 and the CA through extra_hosts"

echo "### redeploy with a changed config"
serial1=$(in_svc ui step certificate inspect --format json /var/lib/freebeer-ui/tls/ui.crt | grep -o '"serial_number": *"[0-9]*"')
docker exec cp-pi1 sh -c 'echo "# changed" >> /opt/freebeer/swarm/config/krb5.conf'
docker exec cp-pi1 /opt/freebeer/swarm/deploy.sh </dev/null >/dev/null || fail "redeploy"
wait_for "idm1 did not come back after the redeploy" sh -c \
  "docker exec cp-pi1 sh -c 'c=\$(docker ps -q -f label=com.docker.swarm.service.name=freebeer_idm1); docker exec \$c grep -q changed /etc/krb5.conf && docker exec \$c /usr/libexec/freebeer/healthcheck'"
ok "an edited config file becomes a new config on redeploy"
serial2=$(in_svc ui step certificate inspect --format json /var/lib/freebeer-ui/tls/ui.crt | grep -o '"serial_number": *"[0-9]*"')
[ "$serial1" = "$serial2" ] || fail "the UI certificate was reissued on redeploy"
ok "the UI keeps its certificate across redeploys"
echo "### all checks passed"
