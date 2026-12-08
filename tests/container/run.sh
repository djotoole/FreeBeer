#!/bin/sh
# End-to-end test in Alpine edge containers:
#   tests/container/run.sh          build, deploy, check, clean up
#   KEEP=1 tests/container/run.sh   leave the containers running
set -eu
here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"; [ "${KEEP:-}" = 1 ] || docker rm -f idt-net idt-srv idt-cli >/dev/null 2>&1' EXIT

# Test inventory = test hosts + the project's group_vars + example secrets.
mkdir -p "$work/inv"
cp "$here/hosts.yml" "$here/overrides.yml" "$work/inv/"
cp -r "$project/inventory/group_vars" "$work/inv/"
cp "$work/inv/group_vars/all/vault.yml.example" "$work/inv/group_vars/all/vault.yml"
printf '#!/bin/sh\necho Test-Pass-12345\n' > "$work/askpass"; chmod +x "$work/askpass"

docker build --network host -q -t identity-test "$here" >/dev/null
docker rm -f idt-net idt-srv idt-cli >/dev/null 2>&1 || true
docker run -d --init --name idt-net --network none --hostname idm1.example.lan identity-test >/dev/null
docker run -d --init --name idt-srv --network container:idt-net \
  -v "$project:/work:ro" -v "$work/inv:/inv:ro" identity-test >/dev/null
docker run -d --init --name idt-cli --network container:idt-net identity-test >/dev/null
docker exec idt-cli sh -c 'echo "GSSAPIAuthentication yes" > /etc/ssh/sshd_config.d/00-test.conf && rc-service sshd start' >/dev/null 2>&1

play() { docker exec idt-srv sh -c "cd /work && ansible-playbook -i /inv/hosts.yml -e @/inv/overrides.yml $*"; }
play site.yml
echo "### second run must change nothing"
play site.yml | tee "$work/second.log" | tail -3
grep -qE 'changed=[1-9]' "$work/second.log" && { echo "FAIL: not idempotent"; exit 1; }

docker exec idt-srv kadmin.local -q "cpw -pw Test-Pass-12345 alice" >/dev/null 2>&1
docker exec idt-srv kadmin.local -q "modprinc -needchange alice" >/dev/null 2>&1
docker cp "$work/askpass" idt-cli:/tmp/askpass >/dev/null
docker exec idt-cli sh -c '
set -e; sleep 3; rc-service nscd restart >/dev/null 2>&1; sleep 1
echo "127.0.0.1 web01.example.lan" >> /etc/hosts
id alice | grep -q "(admins)"                         && echo "ok   alice resolves with groups"
sss_ssh_authorizedkeys alice | grep -q ssh-ed25519    && echo "ok   ssh keys from LDAP"
echo Test-Pass-12345 | kinit alice >/dev/null         && echo "ok   kinit alice"
sudo -u alice sh -c "echo Test-Pass-12345 | sudo -S -p \"\" true" && echo "ok   sudo via PAM + sssd"
SSH_ASKPASS=/tmp/askpass SSH_ASKPASS_REQUIRE=force setsid ssh -p 2222 \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
  -o PreferredAuthentications=password alice@web01.example.lan true && echo "ok   ssh password via KDC"
'
echo "### all checks passed"
