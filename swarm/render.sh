#!/bin/sh
# Render swarm/config/{slapd.conf,kdc.conf,krb5.conf} from the inventory.
#   swarm/render.sh [ansible-playbook options, e.g. -i inventory/swarm.yml]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$here/config"
cd "$here/.."
ansible-playbook "$here/render.yml" "$@"
echo "rendered into $here/config:"; ls "$here/config"
