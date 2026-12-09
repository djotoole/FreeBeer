#!/bin/sh
# End-to-end test of the freebeer-server image:
#   tests/image/run.sh          build, deploy, check, clean up
#   KEEP=1 tests/image/run.sh   leave the containers running
set -eu
here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
names="fb-net fb-ctl fb-idm1 fb-cli"
cleanup() {
  if [ "${KEEP:-}" != 1 ]; then
    docker rm -f -v $names >/dev/null 2>&1 || true
    docker volume rm fb-openldap fb-krb5kdc >/dev/null 2>&1 || true
  fi
  # files written by root inside containers
  docker run --rm -v "$work:/w" alpine:edge rm -rf /w/conf >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/inv" "$work/conf"
cp "$here/hosts.yml" "$here/overrides.yml" "$work/inv/"
cp -r "$project/inventory/group_vars" "$work/inv/"
cp "$work/inv/group_vars/all/vault.yml.example" "$work/inv/group_vars/all/vault.yml"
printf 'test-master-password-123\n' > "$work/master_password"
printf '#!/bin/sh\necho Test-Pass-12345\n' > "$work/askpass"; chmod +x "$work/askpass"

echo "### build images"
docker build --network host -q -f "$project/images/server/Dockerfile" -t freebeer-server "$project" >/dev/null
docker build --network host -q -t identity-test "$project/tests/container" >/dev/null

docker rm -f -v $names >/dev/null 2>&1 || true
docker run -d --init --name fb-net --network none --hostname idm1.example.lan identity-test >/dev/null
docker run -d --init --name fb-ctl --network container:fb-net \
  -v "$project:/work:ro" -v "$work/inv:/inv:ro" -v "$work/conf:/out" \
  -v /var/run/docker.sock:/var/run/docker.sock identity-test >/dev/null
play() { docker exec fb-ctl sh -c "cd /work && ansible-playbook -i /inv/hosts.yml -e @/inv/overrides.yml $*"; }

echo "### render configs from the role templates"
play tests/image/render.yml >/dev/null

start_server() {
  docker run -d --name fb-idm1 --network container:fb-net \
    -e FREEBEER_DOMAIN=example.lan -e FREEBEER_FQDN=idm1.example.lan \
    -v "$work/conf/slapd.conf:/etc/openldap/slapd.conf:ro" \
    -v "$work/conf/krb5.conf:/etc/krb5.conf:ro" \
    -v "$work/conf/kdc.conf:/etc/krb5kdc/kdc.conf:ro" \
    -v "$work/master_password:/run/secrets/freebeer_master_password:ro" \
    -v fb-openldap:/var/lib/openldap -v fb-krb5kdc:/var/lib/krb5kdc \
    freebeer-server >/dev/null
}
wait_healthy() {
  i=0
  until [ "$(docker inspect -f '{{.State.Health.Status}}' fb-idm1)" = healthy ]; do
    i=$((i + 1))
    if [ "$i" -gt 90 ] || [ "$(docker inspect -f '{{.State.Running}}' fb-idm1)" != true ]; then
      echo "FAIL: server not healthy"; docker logs fb-idm1 2>&1 | tail -30; exit 1
    fi
    sleep 2
  done
}

echo "### start freebeer-server"
docker volume rm fb-openldap fb-krb5kdc >/dev/null 2>&1 || true
start_server
# the healthcheck interval is 30s; poll the check directly for a faster start
i=0; until docker exec fb-idm1 /usr/libexec/freebeer/healthcheck 2>/dev/null; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { echo "FAIL: server never became ready"; docker logs fb-idm1 2>&1 | tail -30; exit 1; }
  sleep 2
done
docker logs fb-idm1 2>&1 | grep 'freebeer:' || true

echo "### client container"
docker run -d --init --name fb-cli --network container:fb-net identity-test >/dev/null
docker exec fb-cli sh -c 'echo "GSSAPIAuthentication yes" > /etc/ssh/sshd_config.d/00-test.conf && rc-service sshd start' >/dev/null 2>&1

echo "### directory data and client enrollment"
play playbooks/directory.yml playbooks/clients.yml | tail -4
echo "### second run must change nothing"
play playbooks/directory.yml playbooks/clients.yml | tee "$work/second.log" | tail -3
grep -qE 'changed=[1-9]' "$work/second.log" && { echo "FAIL: not idempotent"; exit 1; }

checks() {
  docker cp "$work/askpass" fb-cli:/tmp/askpass >/dev/null
  docker exec fb-cli sh -c '
  set -e; sleep 3; rc-service nscd restart >/dev/null 2>&1; sleep 1
  grep -q web01 /etc/hosts || echo "127.0.0.1 web01.example.lan" >> /etc/hosts
  id alice | grep -q "(admins)"                         && echo "ok   alice resolves with groups"
  sss_ssh_authorizedkeys alice | grep -q ssh-ed25519    && echo "ok   ssh keys from LDAP"
  echo Test-Pass-12345 | kinit alice >/dev/null         && echo "ok   kinit alice"
  sudo -u alice sh -c "echo Test-Pass-12345 | sudo -S -p \"\" true" && echo "ok   sudo via PAM + sssd"
  SSH_ASKPASS=/tmp/askpass SSH_ASKPASS_REQUIRE=force setsid ssh -p 2222 \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o PreferredAuthentications=password alice@web01.example.lan true && echo "ok   ssh password via KDC"
  '
}
docker exec fb-idm1 kadmin.local -q "cpw -pw Test-Pass-12345 alice" >/dev/null 2>&1
docker exec fb-idm1 kadmin.local -q "modprinc -needchange alice" >/dev/null 2>&1
checks

echo "### recreate the server container: state must survive in the volumes"
docker rm -f fb-idm1 >/dev/null
rm -f "$work/master_password"; : > "$work/master_password"   # not needed after bootstrap
start_server
wait_healthy
docker exec fb-cli sh -c 'kdestroy -A 2>/dev/null; rm -rf /var/lib/sss/db/* /var/lib/sss/mc/*; rc-service identity-sssd restart >/dev/null 2>&1' || true
checks
echo "### all checks passed"
