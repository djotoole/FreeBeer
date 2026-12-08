# FreeBeer

A FreeIPA-style identity service with a small footprint, aimed at a
Raspberry Pi 4 running Alpine Linux. It provides Kerberos single sign-on,
POSIX users and groups, SSH keys, host access rules and sudo rules, using only
packaged software and Ansible:

| Piece | Component |
|---|---|
| Directory | OpenLDAP (`slapd`, mdb) |
| Kerberos KDC | MIT krb5 with its LDAP backend: principals live on the users' LDAP entries |
| Management | Ansible: users, groups and rules are YAML in this repository |
| Clients | Stock sssd + Kerberos; enrolled by Ansible, no custom client |

No LDAP admin password exists anywhere. Root on the server talks to slapd over
`ldapi:///` with SASL EXTERNAL; that covers Ansible, `kdb5_ldap_util`,
`krb5kdc` and `kadmind`. Clients read the directory with their Kerberos host
keytab (SASL GSSAPI).

## Layout

```
site.yml                          server → directory data → clients
playbooks/
  server.yml  directory.yml  clients.yml  unenroll.yml
inventory/
  hosts.yml                       servers and clients; inventory groups = hostgroups
  group_vars/all/identity.yml     realm, domain, Alpine repository settings
  group_vars/all/directory.yml    users, groups, access rules, sudo rules
  group_vars/all/vault.yml.example
roles/
  identity_common/                krb5.conf, Alpine edge repositories, /etc/hosts
  identity_server/                slapd + schemas, KDC/kadmind on the LDAP backend
  identity_data/                  YAML → LDAP entries + Kerberos principals
  identity_client/                keytab, sssd, NSS, PAM, sudo, sshd
tests/container/run.sh            end-to-end test in Alpine edge containers
```

## Quick start

```sh
ansible-galaxy collection install -r requirements.yml
cp inventory/group_vars/all/vault.yml.example inventory/group_vars/all/vault.yml
$EDITOR inventory/group_vars/all/vault.yml     # master password, initial passwords
ansible-vault encrypt inventory/group_vars/all/vault.yml
$EDITOR inventory/hosts.yml inventory/group_vars/all/*.yml
ansible-playbook site.yml --ask-vault-pass
```

Day to day, edit `directory.yml` and run `ansible-playbook playbooks/directory.yml`.
Changes to access or sudo rules also need `playbooks/clients.yml`, because the
rules are rendered onto each client. Users change their own password with
`kpasswd`.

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

## Testing

```sh
tests/container/run.sh
```

This builds an Alpine edge image, starts a server and a client container that
share one network namespace, runs `site.yml` twice (the second run must change
nothing), then checks NSS, SSH keys, `kinit`, sudo through PAM and SSH password
login.

## Not done yet

- TLS on slapd. Sessions are encrypted by GSSAPI (`minssf=56`), but plain LDAP
  binds for apps need TLS; a step-ca issued certificate is the plan.
- Replication: a second server with syncrepl, plus KDC failover.
- DNS record sync (for example to Pi-hole), and a CA (step-ca).
- Password pass-through (`{SASL}` via saslauthd) for apps that only support
  LDAP simple binds.
