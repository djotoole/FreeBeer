"""LDAP operations over SASL GSSAPI, as the logged-in principal.

slapd's ACLs decide what is allowed: "<user>/admin" principals write people
and groups, everyone may edit their own SSH keys, everything else is read-only.
"""
import os
import re
import threading

import ldap
import ldap.modlist
import ldap.sasl
import ldif
from io import StringIO

URI = os.environ["FREEBEER_LDAP_URI"]
BASE_DN = os.environ["FREEBEER_BASE_DN"]
PEOPLE = "ou=people," + BASE_DN
GROUPS = "ou=groups," + BASE_DN
HOME_BASE = os.environ.get("FREEBEER_HOME_BASE", "/home")
DEFAULT_SHELL = os.environ.get("FREEBEER_DEFAULT_SHELL", "/bin/sh")
UID_MIN = int(os.environ.get("FREEBEER_UID_MIN", "10001"))
GID_MIN = int(os.environ.get("FREEBEER_GID_MIN", "20001"))
DISALLOW_ALL_TIX = 0x40

NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
HOME = re.compile(r"^/[A-Za-z0-9_./-]+$")
PHONE = re.compile(r"^[0-9+() .-]{3,32}$")
# person fields the forms edit: form name -> (LDAP attribute, checker)
TEXT_FIELDS = {"phone": "telephoneNumber", "title": "title", "department": "ou"}
SHELL = re.compile(r"^/[A-Za-z0-9_./-]+$")
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SSH_KEY = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com"
    r"|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}( [^\r\n]*)?$"
)

# GSSAPI picks the credential cache from KRB5CCNAME, which is process-wide:
# one LDAP session at a time (the UI serves a handful of administrators).
_lock = threading.Lock()


class DirectoryError(Exception):
    pass


def _s(values):
    return [v.decode() for v in values or []]


def _first(entry, attr, default=""):
    values = entry.get(attr)
    return values[0].decode() if values else default


class Directory:
    def __init__(self, ccache):
        self.ccache = ccache
        self.conn = None

    def __enter__(self):
        _lock.acquire()
        try:
            os.environ["KRB5CCNAME"] = "FILE:" + self.ccache
            self.conn = ldap.initialize(URI)
            self.conn.set_option(ldap.OPT_REFERRALS, 0)
            self.conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)
            self.conn.sasl_interactive_bind_s("", ldap.sasl.gssapi())
        except ldap.LDAPError as exc:
            os.environ.pop("KRB5CCNAME", None)
            _lock.release()
            raise DirectoryError(f"The directory is unreachable ({_msg(exc)}).") from exc
        return self

    def __exit__(self, *exc):
        try:
            self.conn.unbind_s()
        except ldap.LDAPError:
            pass
        os.environ.pop("KRB5CCNAME", None)
        _lock.release()

    def _call(self, fn, *args):
        try:
            return fn(*args)
        except ldap.INSUFFICIENT_ACCESS as exc:
            raise DirectoryError("You are not allowed to do this (LDAP).") from exc
        except ldap.LDAPError as exc:
            raise DirectoryError(_msg(exc)) from exc

    def whoami(self):
        return self._call(self.conn.whoami_s)

    def _search(self, base, filt, attrs, scope=ldap.SCOPE_ONELEVEL):
        try:
            return self._call(self.conn.search_s, base, scope, filt, attrs)
        except DirectoryError:
            raise

    # ---- reading ----------------------------------------------------------

    def users(self):
        rows = self._search(PEOPLE, "(objectClass=posixAccount)",
                            ["uid", "cn", "mail", "uidNumber", "gidNumber", "loginShell",
                             "homeDirectory", "sshPublicKey", "krbTicketFlags",
                             "krbPrincipalName", "telephoneNumber", "title", "ou"])
        users = []
        for dn, e in rows:
            flags = int(_first(e, "krbTicketFlags", "0") or 0)
            users.append({
                "dn": dn,
                "name": _first(e, "uid"),
                "full_name": _first(e, "cn"),
                "email": _first(e, "mail"),
                "uid": int(_first(e, "uidNumber", "0")),
                "gid": int(_first(e, "gidNumber", "0")),
                "phone": _first(e, "telephoneNumber"),
                "title": _first(e, "title"),
                "department": _first(e, "ou"),
                "shell": _first(e, "loginShell", DEFAULT_SHELL),
                "home": _first(e, "homeDirectory"),
                "ssh_keys": _s(e.get("sshPublicKey")),
                "has_principal": bool(e.get("krbPrincipalName")),
                "disabled": bool(flags & DISALLOW_ALL_TIX),
            })
        return sorted(users, key=lambda u: u["name"])

    def user(self, name):
        for u in self.users():
            if u["name"] == name:
                return u
        raise DirectoryError(f"No user {name}.")

    def groups(self, include_private=False):
        users = {u["name"]: u["uid"] for u in self.users()}
        rows = self._search(GROUPS, "(objectClass=posixGroup)",
                            ["cn", "gidNumber", "description", "memberUid"])
        groups = []
        for dn, e in rows:
            name, gid = _first(e, "cn"), int(_first(e, "gidNumber", "0"))
            private = users.get(name) == gid
            if private and not include_private:
                continue
            groups.append({"dn": dn, "name": name, "gid": gid, "private": private,
                           "description": _first(e, "description"),
                           "members": sorted(_s(e.get("memberUid")))})
        return sorted(groups, key=lambda g: g["name"])

    def group(self, name):
        for g in self.groups():
            if g["name"] == name:
                return g
        raise DirectoryError(f"No group {name}.")

    def groups_of(self, name):
        return [g["name"] for g in self.groups() if name in g["members"]]

    # ---- writing (admins) -------------------------------------------------

    def _names_in_use(self):
        return ({u["name"] for u in self.users()}
                | {g["name"] for g in self.groups(include_private=True)})

    def _next_id(self, used, start):
        return max([i for i in used if i >= start] + [start - 1]) + 1

    def add_user(self, name, full_name, email, shell, ssh_keys, uid=None,
                 primary_group="", home="", extra=None):
        _check_name(name)
        if name in self._names_in_use():
            raise DirectoryError(f"The name {name} is already used by a user or group.")
        used = ({u["uid"] for u in self.users()}
                | {g["gid"] for g in self.groups(include_private=True)})
        if uid:
            uid = _check_id(uid)
            if uid in used:
                raise DirectoryError(f"The id {uid} is already used.")
        else:
            uid = self._next_id({i for i in used if i < GID_MIN}, UID_MIN)
            if uid >= GID_MIN:
                raise DirectoryError("No free user ids left below the group id range.")
        gid = self.group(primary_group)["gid"] if primary_group else uid
        full_name = _check_full_name(full_name or name)
        attrs = {
            "objectClass": [b"inetOrgPerson", b"posixAccount", b"ldapPublicKey"],
            "uid": [name.encode()],
            "cn": [full_name.encode()],
            "sn": [full_name.split()[-1].encode()],
            "uidNumber": [str(uid).encode()],
            "gidNumber": [str(gid).encode()],
            "homeDirectory": [_check_home(home or f"{HOME_BASE}/{name}").encode()],
            "loginShell": [_check_shell(shell).encode()],
        }
        for attr, value in _text_fields(extra or {}).items():
            if value:
                attrs[attr] = [value.encode()]
        if len(full_name.split()) > 1:
            attrs["givenName"] = [full_name.split()[0].encode()]
        if email:
            attrs["mail"] = [_check_email(email).encode()]
        keys = _check_keys(ssh_keys)
        if keys:
            attrs["sshPublicKey"] = [k.encode() for k in keys]
        self._call(self.conn.add_s, f"cn={name},{GROUPS}",
                   list({"objectClass": [b"posixGroup"], "cn": [name.encode()],
                         "gidNumber": [str(uid).encode()]}.items()))
        self._call(self.conn.add_s, f"uid={name},{PEOPLE}", list(attrs.items()))
        return f"uid={name},{PEOPLE}"

    def update_user(self, name, full_name, email, shell, ssh_keys, home="",
                    primary_group=None, extra=None):
        full_name = _check_full_name(full_name or name)
        user = self.user(name)
        mods = [
            (ldap.MOD_REPLACE, "cn", [full_name.encode()]),
            (ldap.MOD_REPLACE, "sn", [full_name.split()[-1].encode()]),
            (ldap.MOD_REPLACE, "givenName",
             [full_name.split()[0].encode()] if len(full_name.split()) > 1 else None),
            (ldap.MOD_REPLACE, "mail", [_check_email(email).encode()] if email else None),
            (ldap.MOD_REPLACE, "loginShell", [_check_shell(shell).encode()]),
            (ldap.MOD_REPLACE, "homeDirectory", [_check_home(home or user["home"]).encode()]),
        ]
        if primary_group is not None:
            gid = self.group(primary_group)["gid"] if primary_group else user["uid"]
            mods.append((ldap.MOD_REPLACE, "gidNumber", [str(gid).encode()]))
        for attr, value in _text_fields(extra or {}).items():
            mods.append((ldap.MOD_REPLACE, attr, [value.encode()] if value else None))
        self._call(self.conn.modify_s, f"uid={name},{PEOPLE}", mods)
        self.set_ssh_keys(name, ssh_keys)

    def set_ssh_keys(self, name, ssh_keys):
        keys = _check_keys(ssh_keys)
        self._call(self.conn.modify_s, f"uid={name},{PEOPLE}",
                   [(ldap.MOD_REPLACE, "sshPublicKey", [k.encode() for k in keys] or None)])

    def set_memberships(self, name, wanted):
        for g in self.groups():
            dn = g["dn"]
            if g["name"] in wanted and name not in g["members"]:
                self._call(self.conn.modify_s, dn, [(ldap.MOD_ADD, "memberUid", [name.encode()])])
            elif g["name"] not in wanted and name in g["members"]:
                self._call(self.conn.modify_s, dn, [(ldap.MOD_DELETE, "memberUid", [name.encode()])])

    def delete_user(self, name):
        self.set_memberships(name, [])
        user = self.user(name)
        self._call(self.conn.delete_s, user["dn"])
        for g in self.groups(include_private=True):
            if g["name"] == name and g["gid"] == user["uid"]:
                self._call(self.conn.delete_s, g["dn"])

    def add_group(self, name, description):
        _check_name(name)
        if name in self._names_in_use():
            raise DirectoryError(f"The name {name} is already used by a user or group.")
        gid = self._next_id({g["gid"] for g in self.groups(include_private=True)}, GID_MIN)
        attrs = {"objectClass": [b"posixGroup"], "cn": [name.encode()],
                 "gidNumber": [str(gid).encode()]}
        if description:
            attrs["description"] = [_check_full_name(description).encode()]
        self._call(self.conn.add_s, f"cn={name},{GROUPS}", list(attrs.items()))

    def update_group(self, name, description, members):
        group = self.group(name)
        known = {u["name"] for u in self.users()}
        unknown = set(members) - known
        if unknown:
            raise DirectoryError("Unknown users: " + ", ".join(sorted(unknown)))
        self._call(self.conn.modify_s, group["dn"], [
            (ldap.MOD_REPLACE, "description",
             [_check_full_name(description).encode()] if description else None),
            (ldap.MOD_REPLACE, "memberUid", [m.encode() for m in sorted(set(members))] or None),
        ])

    def delete_group(self, name):
        self._call(self.conn.delete_s, self.group(name)["dn"])


class Browser(Directory):
    """Generic entry editor (administrators). slapd's ACLs still apply."""

    def entry(self, dn):
        rows = self._call(self.conn.search_s, dn, ldap.SCOPE_BASE, "(objectClass=*)", ["*", "+"])
        if not rows:
            raise DirectoryError(f"No entry {dn}.")
        user_attrs, op_attrs = [], []
        ops = set(self._call(self.conn.search_s, dn, ldap.SCOPE_BASE, "(objectClass=*)", ["+"])[0][1])
        for attr in sorted(rows[0][1], key=str.lower):
            values = [_show(v) for v in rows[0][1][attr]]
            (op_attrs if attr in ops else user_attrs).append((attr, values))
        return {"dn": rows[0][0], "attrs": user_attrs, "operational": op_attrs}

    def children(self, dn):
        try:
            rows = self._call(self.conn.search_s, dn, ldap.SCOPE_ONELEVEL, "(objectClass=*)",
                              ["objectClass", "hasSubordinates"])
        except DirectoryError:
            return []
        out = [{"dn": d, "rdn": d.split(",", 1)[0],
                "classes": [c.decode() for c in e.get("objectClass", [])],
                "children": _first(e, "hasSubordinates") == "TRUE"} for d, e in rows]
        return sorted(out, key=lambda c: c["rdn"].lower())

    def add_value(self, dn, attr, value):
        _check_attr(attr)
        if not value:
            raise DirectoryError("Enter a value.")
        self._call(self.conn.modify_s, dn, [(ldap.MOD_ADD, attr, [value.encode()])])

    def replace_value(self, dn, attr, old, new):
        _check_attr(attr)
        if not new:
            raise DirectoryError("Enter a value.")
        self._call(self.conn.modify_s, dn, [(ldap.MOD_DELETE, attr, [old.encode()]),
                                             (ldap.MOD_ADD, attr, [new.encode()])])

    def delete_value(self, dn, attr, value):
        _check_attr(attr)
        self._call(self.conn.modify_s, dn, [(ldap.MOD_DELETE, attr, [value.encode()])])

    def delete_entry(self, dn):
        if self.children(dn):
            raise DirectoryError("Delete the entries below it first.")
        self._call(self.conn.delete_s, dn)

    def add_ldif(self, text):
        parser = ldif.LDIFRecordList(StringIO(text.replace("\r\n", "\n")))
        try:
            parser.parse()
        except Exception as exc:  # the parser raises ValueError and friends
            raise DirectoryError(f"That is not valid LDIF: {exc}") from exc
        if not parser.all_records:
            raise DirectoryError("The LDIF holds no entries.")
        for dn, attrs in parser.all_records:
            self._call(self.conn.add_s, dn, ldap.modlist.addModlist(attrs))
        return [dn for dn, _ in parser.all_records]


def _show(value):
    try:
        text = value.decode()
        if text.isprintable():
            return {"text": text, "binary": False}
    except UnicodeDecodeError:
        pass
    return {"text": f"(binary, {len(value)} bytes)", "binary": True}


ATTR = re.compile(r"^[A-Za-z][A-Za-z0-9-]*(;[A-Za-z0-9-]+)*$")


def _check_attr(attr):
    if not ATTR.match(attr or ""):
        raise DirectoryError("That is not an attribute name.")


def _check_id(value):
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise DirectoryError("Ids are whole numbers.") from exc
    if not 1000 <= number < 2**31:
        raise DirectoryError("Ids must be 1000 or more.")
    return number


def _check_home(path):
    path = (path or "").strip()
    if not HOME.match(path):
        raise DirectoryError("The home directory must be an absolute path.")
    return path


def _text_fields(values):
    out = {}
    for field, attr in TEXT_FIELDS.items():
        if field not in values:
            continue
        value = " ".join((values.get(field) or "").split())
        if len(value) > 128:
            raise DirectoryError(f"The {field} is too long.")
        if field == "phone" and value and not PHONE.match(value):
            raise DirectoryError("That phone number does not look valid.")
        out[attr] = value
    return out


def _msg(exc):
    info = exc.args[0] if exc.args and isinstance(exc.args[0], dict) else {}
    return info.get("info") or info.get("desc") or str(exc)


def _check_name(name):
    if not NAME.match(name or ""):
        raise DirectoryError("Names are 1-32 lowercase letters, digits, '-' or '_', "
                             "starting with a letter or '_'.")


def _check_full_name(text):
    text = " ".join((text or "").split())
    if not text or len(text) > 128:
        raise DirectoryError("Names and descriptions must be 1-128 characters.")
    return text


def _check_email(email):
    if not EMAIL.match(email.strip()):
        raise DirectoryError("That e-mail address does not look valid.")
    return email.strip()


def _check_shell(shell):
    shell = (shell or DEFAULT_SHELL).strip()
    if not SHELL.match(shell):
        raise DirectoryError("The shell must be an absolute path, such as /bin/sh.")
    return shell


def _check_keys(text):
    # one per line; duplicates dropped (LDAP refuses repeated values)
    keys = list(dict.fromkeys(line.strip() for line in (text or "").splitlines() if line.strip()))
    for key in keys:
        if not SSH_KEY.match(key):
            raise DirectoryError("Not an OpenSSH public key: " + key[:40] + "...")
    return keys
