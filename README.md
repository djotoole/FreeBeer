# FreeBeer

> **Status: alpha.** FreeBeer works end to end and is tested, but it is
> young: expect changes, and don't rely on it in production yet. See
> [Not done yet](#not-done-yet) for what is missing.

A FreeIPA-style identity service with a small footprint, aimed at a
Raspberry Pi 4 running Alpine Linux. It provides Kerberos single sign-on,
POSIX users and groups, SSH keys, host access rules and sudo rules, using only
packaged software and Ansible:

| Piece | Component |
|---|---|
| Directory | OpenLDAP (`slapd`, mdb) |
| Kerberos KDC | MIT krb5 with its LDAP backend: principals live on the users' LDAP entries |
| Management | freebeer-ui (web) for people and groups; Ansible for servers, clients, access and sudo rules |
| Certificates | Smallstep step-ca (X.509, ACME) |
| Clients | Stock sssd + Kerberos; enrolled by Ansible, no custom client |

No LDAP admin password exists anywhere. Root on the server talks to slapd over
`ldapi:///` with SASL EXTERNAL; that covers Ansible, `kdb5_ldap_util`,
`krb5kdc` and `kadmind`. Clients read the directory with their Kerberos host
keytab (SASL GSSAPI).

## Layout

```
site.yml                          swarm → servers → directory data → clients
playbooks/
  swarm.yml  server.yml  directory.yml  clients.yml  unenroll.yml  locate.yml
inventory/
  swarm.yml                       default: Swarm nodes, FreeBeer services, clients
  plain.yml                       alternative: servers as plain Alpine hosts
  group_vars/freebeer_containers.yml  how Ansible reaches Swarm-hosted servers
  group_vars/all/identity.yml     realm, domain, Alpine repository settings
  group_vars/all/directory.yml    users, groups, access rules, sudo rules
  group_vars/all/vault.yml.example
roles/
  identity_defaults/              shared defaults (no tasks)
  swarm_cluster/                  Docker + Swarm on Alpine nodes, node labels
  identity_swarm/                 freebeer-server stack: image, configs, secret, deploy
  step_ca/                        step-ca stack: certificate authority on one node
  identity_ui/                    freebeer-ui stack: web UI, TLS from step-ca
  identity_common/                krb5.conf, Alpine edge repositories, /etc/hosts
  identity_server/                slapd + schemas, KDC/kadmind on the LDAP backend
  identity_data/                  YAML → LDAP entries + Kerberos principals
  identity_client/                keytab, sssd, NSS, PAM, sudo, sshd
images/server/                    freebeer-server container image (s6-overlay)
images/step-ca/                   freebeer-step-ca: step-ca, initialises itself
images/ui/                        freebeer-ui: web UI (Flask + gunicorn, no JavaScript)
images/step-cli/                  freebeer-step: Smallstep CLI (`step`) tool image
tests/container/run.sh            end-to-end test, server role on a plain host
tests/image/run.sh                end-to-end test, server as a container
tests/swarm/run.sh                end-to-end test, Swarm deployment (with step-ca and the UI)
tests/ui/check.py                 drives freebeer-ui's forms like a browser
tests/preview/run.sh              local preview of the UI on 127.0.0.1:8080
```

## Quick start

```sh
ansible-galaxy collection install -r requirements.yml
cp inventory/group_vars/all/vault.yml.example inventory/group_vars/all/vault.yml
$EDITOR inventory/group_vars/all/vault.yml     # master password, initial passwords
ansible-vault encrypt inventory/group_vars/all/vault.yml
$EDITOR inventory/swarm.yml inventory/group_vars/all/*.yml
ansible-playbook site.yml --ask-vault-pass
```

`site.yml` works with either inventory: `inventory/swarm.yml` (the default in
`ansible.cfg`) or `-i inventory/plain.yml`. Plays with no matching hosts are
skipped.

Day to day, manage people and groups in **freebeer-ui**
(`https://id.example.lan:8443/`, sign in as `alice/admin`). `directory.yml`
only seeds the directory on the first run (see "Web UI" below). Access and
sudo rules stay in `directory.yml`: after changing them run
`playbooks/clients.yml`, because the rules are rendered onto each client.
Users change their own password and SSH keys in the UI, or with `kpasswd`.

Inventory hostnames must be FQDNs, and each host's own hostname must match,
because Kerberos host principals are `host/<fqdn>`. DNS is not managed here:
the servers and clients need A records, for example from Pi-hole, or set
`identity_manage_etc_hosts: true`.

## How access works

- **Login access:** a client allows the groups from every
  `identity_access_rules` entry whose `hostgroups` include one of its
  inventory groups (or `all`). sssd enforces this through PAM. On Alpine,
  sshd enforces it with `AllowGroups`. A client with no matching rule lets no
  directory user in.
- **sudo:** matching `identity_sudo_rules` are written to
  `/etc/sudoers.d/identity` and checked with `visudo`.
- **SSH:** keys come from LDAP via `sss_ssh_authorizedkeys`. Kerberos ticket
  logins (GSSAPI) and passwords checked against the KDC also work.

## Web UI (freebeer-ui)

A small web front end, deployed by `site.yml` as its own Swarm stack
(`freebeer-ui`) when `freebeer_ui_enabled` is set (it is, in
`inventory/swarm.yml`). It needs step-ca for its certificate.

**Who can do what.** You sign in with a Kerberos principal:

- `alice`: **self-service**. Change your password, manage your SSH keys, see
  your groups.
- `alice/admin`: **administration**:
  - **People:** create, edit (name, e-mail, phone, title, department, shell,
    home, primary group, SSH keys, groups; uid at creation), reset password,
    account expiry, password policy, disable, delete, make administrator.
  - **Groups:** create, members, delete.
  - **Policies:** Kerberos password policies (length, character classes,
    history, maximum age, lockout), enforced by the KDC.
  - **Directory:** a generic LDAP editor: browse the tree, edit, add and
    remove attribute values, add entries from LDIF, delete leaf entries.
  - **Certificates:** issue from step-ca (new key or your CSR; 1 to 90 days)
    as a `.zip` download, see what was issued here, revoke.

  Administrators are separate `<user>/admin` principals with their own
  password, as in MIT Kerberos practice; `admin: true` in `directory.yml`
  creates one, and the UI can grant it to others. Members of `admins` who sign
  in as themselves get a "Sign in as alice/admin" button; administrators get a
  "Personal account" link back.

The UI has **no account or privileges of its own**. Signing in gets a ticket
for you, kept in a private credential cache inside the container (deleted at
sign-out, never written to a volume). Every
change runs with that ticket: LDAP writes over SASL GSSAPI, Kerberos changes
through `kadmin`. So the existing rules decide what is allowed:

- slapd ACLs: `<user>/admin` principals may write `ou=people` and `ou=groups`;
  everyone may write their own `sshPublicKey`; Kerberos attributes and keys
  are never writable over LDAP.
- `kadm5.acl`: `*/admin` principals may administer Kerberos.
- kadmind and slapd log the real person behind each change.

A compromised UI container therefore holds nothing worth stealing beyond the
sessions in progress.

The directory editor is no back door: it writes as you, so slapd's ACLs
apply. Administrators can change `ou=people` and `ou=groups`; everything else
is read-only, the Kerberos realm container is invisible, and Kerberos
attributes on people cannot be written (use the People page, which goes
through kadmin).

**Certificates.** step-ca cannot check a Kerberos sign-in, so issuing and
revoking ask for the password of step-ca's `admin` provisioner each time; the
UI keeps no CA secret. It is written to a private temporary file for the one
`step` command and deleted. The private key (unless you paste a CSR) exists
only in the downloaded zip. step-ca cannot list what it issued, so the UI
records what was issued through it (names, serial, expiry, who; never keys)
in `/srv/freebeer/ui/state/certificates.json`. Revoking is step-ca's passive
revocation: the certificate can no longer be renewed, but stays valid until
it expires for software that does not check, so prefer short lifetimes. The
admin provisioner allows up to `step_ca_max_cert_duration` (90 days). Passwords that are due for a change (new accounts, resets,
`+needchange`) are changed on the sign-in page. Sessions end with the ticket
(10 hours by default) or when the container restarts.

**Source of truth.** With the UI, LDAP is the source of truth for people and
groups. `identity_directory_mode: seed` (the default) makes the
`identity_data` role create the users, groups and principals in
`directory.yml` only if they are missing, and never change them afterwards,
so Ansible runs do not undo UI edits. `state: absent` still deletes.
`identity_directory_mode: sync` is the old behaviour (YAML is authoritative);
do not use the UI for people then. New ids from the UI start at
`freebeer_ui_uid_min` (10001) for people and `freebeer_ui_gid_min` (20001) for
groups.

**Deployment** (`roles/identity_ui`):

- builds `freebeer-ui` on its node (`freebeer_ui_node`, label `freebeer.ui`);
- host networking on port 8443 (`freebeer_ui_port`), URL
  `https://id.<domain>:8443/` (`freebeer_ui_fqdn`, which DNS must resolve);
- gets its first certificate from step-ca (the `admin` provisioner, run inside
  the step-ca container); the UI then renews it itself with `step ca renew`
  and reloads gunicorn. Ansible re-issues only if it has expired;
- writes the identity servers and the CA into the container's `/etc/hosts`
  (`freebeer_ui_static_hosts`), until DNS resolves them.

Browsers must trust the FreeBeer root CA (the Certificates page shows how).

**The servers need `kadmin/<fqdn>`.** It lets kadmin clients use an existing
ticket. `kdb5_ldap_util` does not create it, so the server image's bootstrap
and the `identity_server` role do. Existing realms get it on the next start
or run.

**Local preview.** `tests/preview/run.sh` starts a throwaway server, step-ca
and the UI in an isolated network namespace and publishes only the UI, on
`http://127.0.0.1:8080/` (about 4 minutes). It prints the test sign-ins.
`tests/preview/run.sh ui` rebuilds and restarts just the UI after code edits;
`tests/preview/run.sh stop` removes everything.

## Alpine notes (edge)

- sssd is only in **edge/testing**. `identity_common` switches Alpine hosts to
  edge main, community and testing, then runs `apk upgrade --available`.
- musl has no NSS, so user and group lookups go through **musl-nscd**, which
  loads `libnss_sss`.
- Alpine's `sudo` is built without PAM, so clients get **sudo-rs** instead.
  It replaces `sudo` in the same apk transaction.
- Alpine's Kerberos sshd (`sshd.krb5`) has no PAM. Hence `AllowGroups`, and
  home directories are created by Ansible instead of `pam_mkhomedir`.
- The packaged sssd OpenRC script loses track of the daemon (`-D` plus
  `command_background`), so the role installs `identity-sssd`, which runs
  sssd under `supervise-daemon`.
- The Alpine package does not create slapd's ldapi socket directory
  (`/var/lib/openldap/run`); the role creates it.

Debian, Ubuntu and RHEL-family clients are supported by `identity_client`, but
only the Alpine path has been tested.

## Server container image

`images/server/` builds `freebeer-server`: slapd, krb5kdc and kadmind in one
Alpine edge container, supervised by s6-overlay. They share the ldapi socket,
so the passwordless SASL EXTERNAL setup is the same as on a plain host.

```sh
docker build -f images/server/Dockerfile -t freebeer-server .
# for the Pi 4, from another machine:
docker buildx build -f images/server/Dockerfile --platform linux/arm64 -t <registry>/freebeer-server --push .
```

| Input | Where |
|---|---|
| `slapd.conf`, `krb5.conf`, `kdc.conf` | Mounted at `/etc/openldap/slapd.conf`, `/etc/krb5.conf`, `/etc/krb5kdc/kdc.conf`, rendered from the role templates. Set `identity_kdc_logging` to `{kdc: STDERR, admin_server: STDERR, default: STDERR}` so the KDC logs to the container output |
| `FREEBEER_DOMAIN`, `FREEBEER_FQDN` | Required. `FREEBEER_REALM` and `FREEBEER_BASE_DN` are derived unless set |
| `FREEBEER_KADMIND` | `1` (default) on the primary server, `0` elsewhere |
| `/run/secrets/freebeer_master_password` | Needed only on first start, to create the realm. The stash file in the volume is used after that |
| Volumes `/var/lib/openldap`, `/var/lib/krb5kdc` | Directory database, slapd keytab, master key stash |

On first start the container creates the base entries, the Kerberos realm and
`ldap/<FREEBEER_FQDN>` with its keytab. On later starts it skips all of that.
If the bootstrap fails, the container stops.

Ansible manages a running container with the `community.docker.docker`
connection: point the server's inventory entry at it with
`ansible_connection: community.docker.docker`, `ansible_host: <container>` and
`ansible_become: false`. `playbooks/directory.yml` and `playbooks/clients.yml`
then work unchanged. Set `identity_ip` to the server's address for
`/etc/hosts`.

## Smallstep CLI image

`images/step-cli/` builds `freebeer-step`, the Smallstep CLI in its own
container, kept apart from the server image. It is Alpine 3.24 with the
packaged `step-cli` (`--build-arg ALPINE_VERSION=edge` for the newest
release), runs as the unprivileged user `step` (uid 1000), and keeps its
state (`$STEPPATH`: CA roots, config) in a volume at `/home/step`.

```sh
docker build -t freebeer-step images/step-cli
docker run --rm -it -v freebeer-step:/home/step freebeer-step version
# work on files in the current directory:
docker run --rm -it -v freebeer-step:/home/step -v "$PWD:/work" -w /work \
  freebeer-step certificate inspect cert.pem
```

It is a tool image, not deployed by the Swarm roles: use it as the client of
the step-ca service below.

## Running on Docker Swarm: one Pi now, more later

`playbooks/swarm.yml` (part of `site.yml`) runs three roles:

- **`swarm_cluster`** on the `swarm_nodes` group (Alpine):
  - installs Docker, the Docker Python libraries and chrony;
  - limits Docker logs, to spare SD cards and SSDs;
  - enables the Pi's memory cgroup in `cmdline.txt` (reboots only if `swarm_reboot: true`);
  - creates the swarm on the first node and joins the others (workers by
    default; set `swarm_role: manager`);
  - labels each node `freebeer.<service>=true` for the FreeBeer services pinned to it.
- **`identity_swarm`** on the `freebeer_containers` group, where each inventory
  host is one FreeBeer server, pinned to the node in `freebeer_node`:
  - builds `freebeer-server` on that node (native arm64 on a Pi, no registry
    needed; set `freebeer_image_build: false` to pull `freebeer_image` instead);
  - renders `slapd.conf`, `kdc.conf` and `krb5.conf` from the shared templates
    into `/etc/freebeer/<service>/`;
  - stores the master password as the Swarm secret `freebeer_master_password`;
  - deploys the `freebeer` stack: one service per server, host networking,
    data in `/srv/freebeer/<service>/`;
  - restarts a service when its configs or image change, but never during
    its first start;
  - waits until the container is healthy.
- **`step_ca`** on the node named by `step_ca_node`, when `step_ca_enabled`
  (both set on `swarm_nodes` in `inventory/swarm.yml`); see below.

The other playbooks first run `playbooks/locate.yml`. It points each
Swarm-hosted server at its running container, so `directory.yml`,
`clients.yml` and `unenroll.yml` run inside it with `docker exec`.
**The controller needs the `docker` CLI**: it reaches the node's Docker
daemon over SSH (`docker --host ssh://<node>`), with the same user and key
Ansible uses. That user must be root or in the `docker` group.

Growing from one Pi:

1. **One Pi.** One manager, one service `idm1` (which also runs kadmind).
   There is no redundancy yet: sssd's cached credentials let logins continue
   through short outages, and backups matter.
2. **Second Pi.** Add it to `swarm_nodes`; it joins as a **worker**. Two
   managers are less fault-tolerant than one, because losing either one stops
   the swarm, so the role refuses exactly two managers. A second FreeBeer
   server (`idm2`, pinned to it) needs LDAP replication first (to do).
3. **Third Pi.** Set `swarm_role: manager` on nodes 2 and 3. The swarm then
   survives losing any one node.

### Certificate authority (step-ca)

step-ca runs as its own stack, `stepca`, separate from `freebeer`, so either
can be redeployed alone. It is one service, `stepca_ca`, pinned to
`step_ca_node` (node label `freebeer.ca`), with host networking on port 9000
(`step_ca_port`).

- **Image.** `freebeer-step-ca` (`images/step-ca/`) is Alpine with
  `step-certificates` and `step-cli`, built on the node like the server image
  (`step_ca_image_build`). It runs as uid 1000; its state is in
  `/srv/freebeer/ca` on the node.
- **First start.** The container runs `step ca init`: a root and an
  intermediate CA named `step_ca_name`, a JWK provisioner `admin`, and an
  ACME provisioner `acme` (`step_ca_acme`). SSH certificate keys are off
  (`step_ca_ssh`). The CA's own certificate covers `step_ca_dns_names`
  (`ca.<domain>`, `localhost`, `127.0.0.1`). These settings only apply when
  the CA is created; later changes do not re-create it.
- **Secrets** (vault → Swarm secrets): `step_ca_password` decrypts the CA
  keys at every start; `step_ca_provisioner_password` protects the `admin`
  provisioner.
- The play ends by printing the CA URL, the root fingerprint and the
  `step ca bootstrap` command that trusts it.

`ca.<domain>` must resolve to the node (DNS, or an `/etc/hosts` entry). From
any machine with `step` (or the `freebeer-step` image):

```sh
step ca bootstrap --ca-url https://ca.example.lan:9000 --fingerprint <root fingerprint>
step ca certificate idm1.example.lan idm1.crt idm1.key --provisioner admin
```

ACME clients (certbot, Caddy, Traefik, acme.sh) use the directory
`https://ca.example.lan:9000/acme/acme/directory`, and must trust the root
(`/srv/freebeer/ca/certs/root_ca.crt` on the node).

Back up `/srv/freebeer/ca`: it holds the CA keys (encrypted with
`step_ca_password`). Losing it means re-issuing every certificate.

### Without Ansible: `swarm/compose.yml`

The same services as one stack (`freebeer`), for `docker stack deploy` or
Portainer: `idm1`, `ca`, `ui`, plus `ui-cert`, a one-off job that issues
the UI's first certificate. Ansible still renders the configs and still
manages people (`playbooks/directory.yml`) and clients; it only stops
deploying the containers. Use this stack or `playbooks/swarm.yml` for a
cluster, not both: the stack keeps its data in Docker volumes, the roles
in `/srv/freebeer`.

```sh
cp swarm/freebeer.env.example swarm/freebeer.env   # names, addresses
swarm/render.sh                                    # configs from the inventory
docker node update --label-add freebeer.idm1=true pi1
docker node update --label-add freebeer.ca=true pi1
docker node update --label-add freebeer.ui=true pi1
swarm/deploy.sh                                    # on a manager
```

- `deploy.sh` asks for each missing secret (`freebeer_master_password`,
  `step_ca_password`, `step_ca_provisioner_password`) and stores it only
  as a Swarm secret. It names each config after its checksum, so an
  edited config file is rolled out on the next deploy.
- Build or load the images on the labelled node first, or push them to a
  registry and set the `*_IMAGE` variables.
- The UI and `ui-cert` must run on the CA's node: the job reads the root
  from the CA's volume. The UI restarts until the job has delivered its
  certificate, then renews it itself.
- Only `idm1`: a second server needs LDAP replication (not done yet).
- Back up the volumes `freebeer_ca-data`, `freebeer_idm1-openldap` and
  `freebeer_idm1-krb5kdc` on their node.

## Testing

```sh
tests/container/run.sh   # server role on a plain (container) host
tests/image/run.sh       # freebeer-server image, managed through docker exec
tests/swarm/run.sh       # Swarm: node setup, stack deploy, enrollment, step-ca
tests/compose/run.sh     # swarm/compose.yml with render.sh and deploy.sh
```

The Swarm test runs Docker inside a **privileged** container standing in for
a Pi, with no network access. It skips chrony there, because a privileged
container could set the host's clock, and preloads the image instead of
building it. It also bootstraps a `freebeer-step` client against the
deployed step-ca, checks the ACME provisioner, issues and verifies a
certificate, then kills the CA container and checks it returns with the same
root. Then `tests/ui/check.py` drives freebeer-ui over HTTPS (trusting the
step-ca root): first sign-in with a forced password change, creating a person
and a group, resetting and disabling, granting and removing an administrator,
deleting, self-service password and SSH keys, and refusals (non-admins,
forged form tokens, disabled accounts). A client then checks the results
(NSS, `kinit`, SSH keys), and a further `site.yml` run must change nothing and
keep the UI's changes.

Both start a server and a client that share one network namespace, so Docker
bridge networking is not needed. Each runs the playbooks twice (the second run
must change nothing), then checks NSS, SSH keys, `kinit`, sudo through PAM and
SSH password login. The image test also recreates the server container and
repeats the checks, to prove that all state lives in the volumes.

## Not done yet

- TLS on slapd. Sessions are encrypted by GSSAPI (`minssf=56`), but plain LDAP
  binds for apps need TLS, from a step-ca certificate (the CA is deployed;
  issuing and renewing slapd's certificate is not wired up yet).
- Replication: a second server with syncrepl, plus KDC failover.
- Swarm: the image build on the node (`freebeer_image_build`), chrony, the
  Pi `cmdline.txt` edit and multi-node joins are written but untested; the
  test covers a single offline node.
- arm64 image build: the Dockerfile is architecture-neutral, but it has only
  been built and tested on x86_64.
- DNS record sync (for example to Pi-hole).
- step-ca: clients do not yet install its root certificate, and the CA has a
  single instance (no HA; back up `/srv/freebeer/ca`).
- freebeer-ui: access and sudo rules and enrolled hosts are not in the UI
  yet (rules are still YAML). No audit view (the servers' logs have it). One
  instance; sessions are lost on restart. Revocation is passive (no CRL or
  OCSP).
- Password pass-through (`{SASL}` via saslauthd) for apps that only support
  LDAP simple binds.

## License

Apache License 2.0, see [LICENSE](LICENSE).
