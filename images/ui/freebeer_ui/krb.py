"""Kerberos operations, run as the logged-in principal.

The UI holds no credentials of its own: login gets a ticket for the person
into a private credential cache, and every kadmin call uses that cache, so
kadm5.acl decides what they may do and kadmind logs who did it.
"""
import fnmatch
import os
import re
import secrets
import subprocess
import time

CC_DIR = os.environ.get("FREEBEER_UI_CC_DIR", "/run/freebeer-ui")
REALM = os.environ["FREEBEER_REALM"]
# kadmin -c needs a service ticket for kadmin/<admin server> in the cache.
KADMIN_SERVICE = "kadmin/" + os.environ["FREEBEER_KADMIN_SERVER"]
# kadmin -q prints errors but exits 0, so its output is checked instead.
KADMIN_ERROR = re.compile(
    r"usage:|while |[Ee]rror|does not exist|[Ii]nvalid|[Cc]annot|[Uu]nauthori[sz]ed|[Pp]ermission denied"
)
PRINCIPAL = re.compile(r"^[a-z_][a-z0-9_-]{0,31}(/admin)?$")
# kadmin -q takes the password inside a double-quoted argument.
BAD_PASSWORD_CHARS = re.compile(r'["\\\n\r]')
MIN_PASSWORD = 10


class KerberosError(Exception):
    pass


class PasswordExpired(KerberosError):
    pass


def _run(argv, ccache=None, stdin=None):
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "C",
        "KRB5_CONFIG": os.environ.get("KRB5_CONFIG", "/etc/krb5.conf"),
        # never fall back to a shared default cache
        "KRB5CCNAME": "FILE:" + (ccache or os.devnull),
    }
    try:
        return subprocess.run(argv, input=stdin, env=env, capture_output=True,
                              text=True, timeout=30)
    except subprocess.TimeoutExpired as exc:
        raise KerberosError("The Kerberos server did not answer in time.") from exc


def check_new_password(password, confirm):
    if password != confirm:
        raise KerberosError("The new passwords do not match.")
    if len(password) < MIN_PASSWORD:
        raise KerberosError(f"Passwords need at least {MIN_PASSWORD} characters.")
    if BAD_PASSWORD_CHARS.search(password):
        raise KerberosError("Passwords cannot contain double quotes, backslashes or line breaks.")


def new_ccache():
    os.makedirs(CC_DIR, mode=0o700, exist_ok=True)
    return os.path.join(CC_DIR, "cc_" + secrets.token_hex(16))


def drop_ccache(path):
    if path and os.path.dirname(path) == CC_DIR:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def sweep_ccaches(max_age=24 * 3600):
    """Remove credential caches of sessions that were never logged out."""
    now = time.time()
    try:
        names = os.listdir(CC_DIR)
    except FileNotFoundError:
        return
    for name in names:
        path = os.path.join(CC_DIR, name)
        try:
            if now - os.stat(path).st_mtime > max_age:
                os.unlink(path)
        except FileNotFoundError:
            pass


def login(principal, password, new_password=None):
    """Get a ticket for principal into a new cache; returns the cache path.

    Raises PasswordExpired when the password must be changed first; call again
    with new_password to change it and log in.
    """
    if not PRINCIPAL.match(principal):
        raise KerberosError("Unknown user or wrong password.")
    ccache = new_ccache()
    stdin = password + "\n"
    if new_password is not None:
        stdin += new_password + "\n" + new_password + "\n"
    p = _run(["kinit", f"{principal}@{REALM}"], ccache=ccache, stdin=stdin)
    out = p.stdout + p.stderr
    if p.returncode == 0:
        os.chmod(ccache, 0o600)
        return ccache
    drop_ccache(ccache)
    if "expired" in out.lower() and new_password is None:
        raise PasswordExpired("Your password has expired. Choose a new one.")
    if "rejected" in out.lower():
        reason = out.split("rejected:", 1)[-1].strip().splitlines()[0] if "rejected:" in out else ""
        raise KerberosError("The new password was rejected. " + reason)
    if "revoked" in out.lower():
        raise KerberosError("This account is disabled.")
    raise KerberosError("Unknown user or wrong password.")


def valid(ccache):
    return bool(ccache) and os.path.exists(ccache) and _run(["klist", "-s"], ccache=ccache).returncode == 0


def change_password(principal, old, new):
    """Self-service change through the kpasswd protocol (old password needed)."""
    ccache = new_ccache()
    try:
        p = _run(["kpasswd", f"{principal}@{REALM}"], ccache=ccache,
                 stdin=f"{old}\n{new}\n{new}\n")
    finally:
        drop_ccache(ccache)
    out = p.stdout + p.stderr
    if p.returncode != 0:
        if "incorrect" in out.lower():
            raise KerberosError("The current password is wrong.")
        if "rejected" in out.lower() or "too short" in out.lower():
            raise KerberosError("The new password was rejected by the server.")
        raise KerberosError("Changing the password failed.")


def kadmin(ccache, query):
    if _run(["kvno", "-q", f"{KADMIN_SERVICE}@{REALM}"], ccache=ccache).returncode != 0:
        raise KerberosError("Cannot reach kadmin, or your sign-in expired.")
    p = _run(["kadmin", "-c", "FILE:" + ccache, "-q", query], ccache=ccache)
    out = p.stdout + p.stderr
    out = out.replace("\a", "")
    lines = [line for line in out.splitlines()
             if line.strip() and not line.startswith(("Authenticating as", "Administration credentials"))]
    if p.returncode != 0 or KADMIN_ERROR.search("\n".join(lines)):
        detail = " ".join(lines).strip()
        if "nauthori" in detail or "denied" in detail:
            raise KerberosError("You are not allowed to do this (kadmin).")
        raise KerberosError("kadmin: " + (detail or "failed"))
    return lines


def principals(ccache, pattern="*"):
    """Principal names (without realm) matching a shell-style pattern.

    Filtered here: kadmind's own patterns ("listprincs */admin") match nothing
    with the LDAP backend.
    """
    names = {line.strip().rsplit("@", 1)[0]
             for line in kadmin(ccache, "listprincs") if line.strip().endswith("@" + REALM)}
    return {n for n in names if fnmatch.fnmatchcase(n, pattern)}


def add_principal(ccache, principal, password=None, dn=None):
    key = f'+needchange -pw "{password}"' if password else "-randkey"
    link = f" -x dn={dn}" if dn else ""
    kadmin(ccache, f"addprinc {key}{link} {principal}@{REALM}")


def reset_password(ccache, principal, password):
    kadmin(ccache, f'cpw -pw "{password}" {principal}@{REALM}')
    kadmin(ccache, f"modprinc +needchange {principal}@{REALM}")


def set_enabled(ccache, principal, enabled):
    kadmin(ccache, f"modprinc {'+' if enabled else '-'}allow_tix {principal}@{REALM}")


def delete_principal(ccache, principal):
    kadmin(ccache, f"delprinc -force {principal}@{REALM}")
