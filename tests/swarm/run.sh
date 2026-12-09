#!/bin/sh
# End-to-end test of the Swarm deployment:
#   tests/swarm/run.sh          build, deploy, check, clean up
#   KEEP=1 tests/swarm/run.sh   leave the containers running
#
# Containers sharing one network namespace (no Docker bridge networking):
#   sw-pi1  privileged Alpine "Pi" running dockerd (swarm node) and sshd :2223
#   sw-ctl  Ansible controller (docker CLI reaches sw-pi1 over SSH)
#   sw-cli  client to enroll, sshd :2222
# step-ca listens on :9000 in the same namespace; freebeer-step is its client.
# freebeer-ui listens on :8443; tests/ui/check.py drives it from sw-ctl.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
names="sw-net sw-ctl sw-pi1 sw-cli sw-step"
cleanup() {
  if [ "${KEEP:-}" = 1 ]; then echo "kept containers; inventory in $work"; return; fi
  docker rm -f -v $names >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/inv"
cp "$here/hosts.yml" "$here/overrides.yml" "$work/inv/"
cp -r "$project/inventory/group_vars" "$work/inv/"
cp "$work/inv/group_vars/all/vault.yml.example" "$work/inv/group_vars/all/vault.yml"
printf '#!/bin/sh\necho Test-Pass-12345\n' > "$work/askpass"; chmod +x "$work/askpass"

echo "### build images"
docker build --network host -q -t identity-test "$project/tests/container" >/dev/null
docker build --network host -q -t freebeer-swarm-node -f "$here/Dockerfile.node" "$here" >/dev/null
docker build --network host -q -f "$project/images/server/Dockerfile" -t freebeer-server "$project" >/dev/null
docker build --network host -q -t freebeer-step-ca "$project/images/step-ca" >/dev/null
docker build --network host -q -t freebeer-step "$project/images/step-cli" >/dev/null
docker build --network host -q -t freebeer-ui "$project/images/ui" >/dev/null

docker rm -f -v $names >/dev/null 2>&1 || true
docker run -d --init --name sw-net --network none --hostname idm1.example.lan identity-test >/dev/null
docker run -d --init --name sw-pi1 --network container:sw-net --privileged \
  -v /var/lib/docker freebeer-swarm-node >/dev/null
docker run -d --init --name sw-ctl --network container:sw-net \
  -v "$project:/work:ro" -v "$work/inv:/inv:ro" identity-test >/dev/null
docker run -d --init --name sw-cli --network container:sw-net identity-test >/dev/null
for c in sw-pi1 sw-cli; do
  docker exec $c sh -c 'echo "GSSAPIAuthentication yes" > /etc/ssh/sshd_config.d/00-test.conf && rc-service sshd start' >/dev/null 2>&1
done
# docker CLI on the controller reaches the node's daemon over SSH
docker exec sw-ctl sh -c 'printf "Host 127.0.0.1\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n" > /root/.ssh/config'

play() { docker exec sw-ctl sh -c "cd /work && ansible-playbook -i /inv/hosts.yml -e @/inv/overrides.yml $*"; }

echo "### swarm node (step-ca and the UI wait for site.yml: images are preloaded below)"
play playbooks/swarm.yml --limit swarm_nodes -e step_ca_enabled=false -e freebeer_ui_enabled=false | tee "$work/node.log" | tail -3
grep -qE 'failed=[1-9]' "$work/node.log" && { echo "FAIL: node setup"; exit 1; }
echo "### preload the images into the node's Docker (no registry, offline)"
docker save freebeer-server:latest freebeer-step-ca:latest freebeer-ui:latest | docker exec -i sw-pi1 docker load -q

echo "### site.yml: swarm, stack, directory, clients"
play site.yml | tail -5
echo "### second run must change nothing"
play site.yml | tee "$work/second.log" | tail -4
grep -qE 'changed=[1-9]' "$work/second.log" && { grep -B3 -E '^changed' "$work/second.log" | grep -E '^TASK|changed'; echo "FAIL: not idempotent"; exit 1; }

docker exec sw-pi1 sh -c 'docker node ls --format "node {{.Hostname}} {{.ManagerStatus}} {{.Status}}"; docker service ls --format "service {{.Name}} {{.Replicas}}"'

checks() {
  docker cp "$work/askpass" sw-cli:/tmp/askpass >/dev/null
  docker exec sw-cli sh -c '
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
fb() { docker exec sw-pi1 sh -c "docker exec \$(docker ps -q -f label=com.docker.swarm.service.name=freebeer_idm1) $*"; }
fb kadmin.local -q \"cpw -pw Test-Pass-12345 alice\" >/dev/null 2>&1
fb kadmin.local -q \"modprinc -needchange alice\" >/dev/null 2>&1
checks

ca_checks() {
  fp=$(docker exec sw-pi1 sh -c 'docker exec $(docker ps -q -f label=com.docker.swarm.service.name=stepca_ca) step certificate fingerprint /home/step/certs/root_ca.crt')
  docker rm -f sw-step >/dev/null 2>&1 || true
  docker run --rm --name sw-step --network container:sw-net --entrypoint sh freebeer-step -c "
  set -e
  step ca bootstrap --ca-url https://127.0.0.1:9000 --fingerprint $fp >/dev/null 2>&1 && echo 'ok   step ca bootstrap (root fingerprint pinned)'
  step ca health | grep -q ok                                                && echo 'ok   step-ca healthy'
  step ca provisioner list | grep -q '\"type\": \"ACME\"'                    && echo 'ok   ACME provisioner'
  printf %s change-me-provisioner-password > /tmp/pp
  step ca certificate idm1.example.lan /tmp/c.crt /tmp/c.key --provisioner admin --provisioner-password-file /tmp/pp >/dev/null 2>&1
  step certificate verify /tmp/c.crt --roots \$STEPPATH/certs/root_ca.crt         && echo 'ok   certificate issued and verifies'
  " || { echo "FAIL: step-ca checks" >&2; exit 1; }
  echo "$fp"
}
# prints the check lines, returns the root fingerprint; fails unless all 4 pass
run_ca_checks() {
  ca_checks > "$work/ca.log" || { cat "$work/ca.log"; exit 1; }
  grep '^ok' "$work/ca.log" >&2
  [ "$(grep -c '^ok' "$work/ca.log")" = 4 ] || { cat "$work/ca.log"; echo "FAIL: step-ca checks" >&2; exit 1; }
  tail -1 "$work/ca.log"
}
echo "### step-ca"
fp1=$(run_ca_checks) || exit 1

echo "### freebeer-ui (HTTPS, certificate from step-ca)"
docker exec sw-ctl sh -c 'grep -q id.example.lan /etc/hosts || echo "127.0.0.1 id.example.lan" >> /etc/hosts'
docker exec sw-pi1 cat /srv/freebeer/ui/tls/root_ca.crt > "$work/root_ca.crt"
docker cp "$work/root_ca.crt" sw-ctl:/tmp/root_ca.crt >/dev/null
docker cp "$project/tests/ui/check.py" sw-ctl:/tmp/check.py >/dev/null
docker exec sw-ctl python3 /tmp/check.py https://id.example.lan:8443 /tmp/root_ca.crt
# the certificate the UI issued (and then revoked): valid chain, renewal refused
mkdir -p "$work/issued"
docker cp sw-ctl:/tmp/issued.zip "$work/issued.zip" >/dev/null
python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$work/issued.zip" "$work/issued"
chmod -R a+rX "$work/issued"
docker run --rm --network container:sw-net -v "$work/issued:/c:ro" --entrypoint sh freebeer-step -c '
  cp /c/* /tmp/ && cd /tmp
  step certificate verify web01.example.lan.crt --roots root_ca.crt && echo "ok   ui-issued certificate chains to the FreeBeer root"
  step certificate inspect web01.example.lan.crt --short | grep -q "www.example.lan" && echo "ok   it carries the extra name"
  ! step ca renew --force --ca-url https://127.0.0.1:9000 --root root_ca.crt web01.example.lan.crt web01.example.lan.key >/dev/null 2>&1 \
    && echo "ok   step-ca refuses to renew it after the revoke"'
docker exec sw-cli sh -c '
  set -e; kdestroy -A 2>/dev/null || true; rm -rf /var/lib/sss/db/* /var/lib/sss/mc/*
  rc-service identity-sssd restart >/dev/null 2>&1; rc-service nscd restart >/dev/null 2>&1; sleep 3
  id carol | grep -q "(web-ops)" && id carol | grep -q "(dev)"   && echo "ok   client: carol (made in the UI) resolves with groups"
  echo Carol-Pass-12345 | kinit carol >/dev/null                  && echo "ok   client: kinit carol with the password she chose"
  sss_ssh_authorizedkeys carol | grep -q carol@test               && echo "ok   client: carol'"'"'s own SSH key"
  ! echo Bob-Pass-12345 | kinit bob >/dev/null 2>&1               && echo "ok   client: disabled bob cannot kinit"
  [ "$(sss_ssh_authorizedkeys alice | wc -l)" = 2 ]                && echo "ok   client: alice has the key added in the UI"
'
echo "### site.yml again: seed mode must keep the UI's changes"
play site.yml | tee "$work/third.log" | tail -4
grep -qE 'changed=[1-9]' "$work/third.log" && { echo "FAIL: not idempotent after UI changes"; exit 1; }
docker exec sw-cli sh -c '
  set -e; rm -rf /var/lib/sss/db/* /var/lib/sss/mc/*; rc-service identity-sssd restart >/dev/null 2>&1; sleep 3
  [ "$(sss_ssh_authorizedkeys alice | wc -l)" = 2 ] && id carol >/dev/null && echo "ok   UI changes survive an Ansible run"
  ! echo Bob-Pass-12345 | kinit bob >/dev/null 2>&1 && echo "ok   bob stays disabled"
'

echo "### kill the container: Swarm must restart it with its state"
docker exec sw-pi1 sh -c 'docker rm -f $(docker ps -q -f label=com.docker.swarm.service.name=freebeer_idm1)' >/dev/null
play playbooks/locate.yml | tail -2
docker exec sw-cli sh -c 'kdestroy -A 2>/dev/null; rm -rf /var/lib/sss/db/* /var/lib/sss/mc/*; rc-service identity-sssd restart >/dev/null 2>&1' || true
checks
docker exec sw-pi1 sh -c 'docker rm -f $(docker ps -q -f label=com.docker.swarm.service.name=stepca_ca)' >/dev/null
i=0; until docker exec sw-pi1 sh -c 'docker ps -q -f label=com.docker.swarm.service.name=stepca_ca -f health=healthy | grep -q .'; do
  i=$((i+1)); [ $i -lt 60 ] || { echo "FAIL: step-ca did not come back"; exit 1; }; sleep 3; done
fp2=$(run_ca_checks) || exit 1
[ "$fp1" = "$fp2" ] && echo "ok   step-ca restarted with the same root" || { echo "FAIL: root changed"; exit 1; }
echo "### all checks passed"
