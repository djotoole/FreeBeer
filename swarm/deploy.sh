#!/bin/sh
# Deploy swarm/compose.yml as the stack "freebeer". Run on a Swarm manager.
#   swarm/deploy.sh            create missing secrets (asks), then deploy
#   STACK=name swarm/deploy.sh another stack name
set -eu
here=$(cd "$(dirname "$0")" && pwd)
stack=${STACK:-freebeer}
env=${FREEBEER_ENV:-$here/freebeer.env}

[ -f "$env" ] || { echo "missing $env: copy freebeer.env.example and edit it" >&2; exit 1; }
for f in slapd.conf kdc.conf krb5.conf; do
  [ -s "$here/config/$f" ] || { echo "missing config/$f: run swarm/render.sh first" >&2; exit 1; }
done
[ "$(docker info --format '{{.Swarm.ControlAvailable}}')" = true ] ||
  { echo "run this on a Swarm manager" >&2; exit 1; }

# Secrets: read from the terminal, never stored on disk here.
for s in freebeer_master_password step_ca_password step_ca_provisioner_password; do
  docker secret inspect "$s" >/dev/null 2>&1 && continue
  [ -t 0 ] || { echo "secret $s is missing; run interactively to create it" >&2; exit 1; }
  stty -echo; printf 'Value for secret %s: ' "$s"; read -r v; stty echo; echo
  [ -n "$v" ] || { echo "empty value" >&2; exit 1; }
  printf %s "$v" | docker secret create "$s" - >/dev/null
  unset v
done

# Node labels: warn about anything nothing can be scheduled on.
labels=$(docker node ls -q | xargs docker node inspect --format '{{range $k, $v := .Spec.Labels}}{{$k}}={{$v}} {{end}}')
for l in freebeer.idm1 freebeer.ca freebeer.ui; do
  case " $labels " in *" $l=true "*) ;; *) echo "warning: no node has label $l=true" >&2 ;; esac
done

set -a; . "$env"; set +a
sum() { sha256sum "$1" | cut -c1-12; }
SLAPD_CONF_SUM=$(sum "$here/config/slapd.conf")
KDC_CONF_SUM=$(sum "$here/config/kdc.conf")
KRB5_CONF_SUM=$(sum "$here/config/krb5.conf")
UI_CERT_SUM=$(sum "$here/ui-cert.sh")
export SLAPD_CONF_SUM KDC_CONF_SUM KRB5_CONF_SUM UI_CERT_SUM

cd "$here"
docker stack deploy --detach=true --resolve-image never -c compose.yml "$stack"
echo "deployed; watch with: docker stack ps $stack"
