#!/usr/bin/env python3
"""Drive freebeer-ui through its forms, like a browser.

  check.py BASE_URL [CA_FILE]

Expects the test directory: alice/admin with the vault example password
(must be changed at first sign-in), users alice and bob, groups admins and
web-ops. Leaves behind: alice/admin with ADMIN_PW, user carol (web-ops, dev,
password CAROL_PW, one SSH key), group dev, bob disabled, a second SSH key on
alice. The shell part of the test checks those from a client.
"""
import http.cookiejar
import io
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

BASE = sys.argv[1].rstrip("/")
CA = sys.argv[2] if len(sys.argv) > 2 else None
ADMIN_FIRST_PW = "change-me-alice-admin"
ADMIN_PW = "Admin-Pass-12345"
CAROL_FIRST_PW = "Carol-First-123"
CAROL_PW = "Carol-Pass-12345"
CAROL_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICarolCarolCarolCarolCarolCarolCarolCarol carol@test"
ALICE_PW = "Test-Pass-12345"
PROVISIONER_PW = "change-me-provisioner-password"
BASE_DN = "dc=example,dc=lan"
ISSUED_ZIP = "/tmp/issued.zip"
ALICE_KEY2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAliceSecondKeyAliceSecondKeyAliceSecond alice@ui"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Browser:
    def __init__(self):
        ctx = ssl.create_default_context(cafile=CA) if CA else None
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=ctx), NoRedirect())
        self.csrf = ""
        self.page = "/"

    def request(self, path, data=None, follow=True):
        body = urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
        req = urllib.request.Request(BASE + path, data=body)
        if body is not None:
            req.add_header("Referer", BASE + self.page)  # the page holding the form
        try:
            resp = self.opener.open(req, timeout=60)
            raw = resp.read()
            self.last_headers = resp.headers
            if resp.headers.get("Content-Type", "").startswith("application/zip"):
                return resp.status, None, raw
            status, location, text = resp.status, None, raw.decode()
        except urllib.error.HTTPError as err:
            status, location, text = err.code, err.headers.get("Location"), err.read().decode()
        if location and follow:
            u = urllib.parse.urlparse(location)
            return self.request(u.path + ("?" + u.query if u.query else ""))
        if status == 200:
            self.page = path
        m = re.search(r'name="csrf" value="([^"]+)"', text)
        if m:
            self.csrf = m.group(1)
        return status, location, text

    def get(self, path, **kw):
        return self.request(path, **kw)

    def post(self, path, data, **kw):
        return self.request(path, {"csrf": self.csrf, **data}, **kw)


def ok(cond, what, text=""):
    if not cond:
        flash = re.findall(r'class="flash [a-z]+"[^>]*>([^<]*)<', text)
        print(f"FAIL {what}" + (f" (page says: {flash})" if flash else ""))
        sys.exit(1)
    print(f"ok   ui: {what}")


def sign_in(b, principal, password, new=None):
    s, loc, text = b.post("/login", {"principal": principal, "password": password}, follow=False)
    if loc and loc.endswith("/login/expired"):
        ok(new is not None, f"{principal} must change the first password")
        b.get("/login/expired")
        return b.post("/login/expired", {"password": password, "new": new, "confirm": new})
    return b.get(urllib.parse.urlparse(loc).path) if loc else (s, loc, text)


# ---- anonymous --------------------------------------------------------------
b = Browser()
s, _, text = b.get("/healthz")
ok(s == 200 and text.strip() == "ok", "health endpoint")
s, _, text = b.get("/users")
ok("Sign in" in text and "alice/admin" in text, "pages need a sign-in; the page explains the admin login")
s, _, text = b.post("/login", {"principal": "alice/admin", "password": "wrong-password"})
ok(s == 401 and "wrong password" in text, "wrong password refused", text)

# ---- administrator ----------------------------------------------------------
s, _, text = sign_in(b, "alice/admin", ADMIN_FIRST_PW, new=ADMIN_PW)
ok(s == 200 and "<h1>People</h1>" in text and "bob" in text, "alice/admin signed in after password change", text)

b.get("/policies")
s, _, text = b.post("/policies", {"new": "1", "name": "strict", "minlength": "14", "minclasses": "3",
                                  "history": "2", "maxlife_days": "0", "maxfailure": "0"})
ok("Created policy strict" in text and "<code>strict</code>" in text, "created password policy strict", text)

b.get("/users/new")
s, _, text = b.post("/users/new", {
    "name": "carol", "full_name": "Carol Example", "email": "carol@example.lan",
    "phone": "+1 555 0100", "title": "Engineer", "department": "Platform",
    "shell": "/bin/sh", "groups": ["web-ops"], "ssh_keys": "", "expires": "2030-01-01",
    "policy": "strict", "password": CAROL_FIRST_PW, "confirm": CAROL_FIRST_PW})
ok(s == 200 and "Created carol" in text, "created carol with details, expiry and policy", text)
ok('value="+1 555 0100"' in text and 'value="Engineer"' in text and 'value="Platform"' in text,
   "carol's phone, title and department saved", text)
ok('value="2030-01-01"' in text and "<option selected>strict</option>" in text,
   "carol's account expiry and policy saved in Kerberos", text)

s, _, text = b.post("/groups/new", {"name": "dev", "description": "Developers"})
ok(s == 200 and "Created group dev" in text, "created group dev", text)
s, _, text = b.post("/groups/dev", {"description": "Developers", "members": ["carol"]})
ok(s == 200 and "Saved group dev" in text, "carol added to dev", text)

s, _, text = b.post("/users/bob/password", {"password": "Bob-Pass-12345", "confirm": "Bob-Pass-12345"})
ok("New password set for bob" in text, "reset bob's password", text)
s, _, text = b.post("/users/bob/enabled", {"enable": "0"})
ok("bob is now disabled" in text, "disabled bob", text)

s, _, text = b.get("/users/alice")
keys = re.search(r'<textarea name="ssh_keys"[^>]*>([^<]*)</textarea>', text).group(1).strip()
s, _, text = b.post("/users/alice", {
    "full_name": "Alice Example", "email": "alice@example.lan", "shell": "/bin/sh",
    "groups": ["admins"], "ssh_keys": keys + "\n" + ALICE_KEY2})
ok("Saved alice" in text, "added a second SSH key to alice", text)

s, _, text = b.post("/users/alice/enabled", {"enable": "0"})
ok("own account" in text, "an admin cannot disable themself", text)

s, _, text = b.post("/users/new", {"name": "dave", "full_name": "Dave Temp", "shell": "/bin/sh"})
ok("Created dave" in text, "created dave without a password", text)
s, _, text = b.post("/users/dave/admin", {"grant": "1", "password": "Dave-Admin-123", "confirm": "Dave-Admin-123"})
ok("dave/admin created" in text, "made dave an administrator", text)
s, _, text = b.get("/users")
ok(re.search(r"<code>dave</code></a> <span class=\"badge admin\">", text), "dave listed as admin", text)
ok(re.search(r"<code>alice</code></a> <span class=\"badge admin\">", text), "alice listed as admin", text)
s, _, text = b.post("/users/dave/delete", {"confirm_name": "dave"})
ok("Deleted dave" in text and "dave" not in text.split("<tbody>")[1], "deleted dave", text)
s, _, text = Browser().post("/login", {"principal": "dave/admin", "password": "Dave-Admin-123"})
ok(s == 401, "dave/admin was deleted too", text)

s, _, text = b.post("/users/new", {"name": "web-ops", "full_name": "Clash", "shell": "/bin/sh"})
ok(s == 400 and "already used" in text, "user names cannot clash with groups", text)

# ---- directory editor
bob_dn = f"uid=bob,ou=people,{BASE_DN}"
s, _, text = b.get("/directory?" + urllib.parse.urlencode({"dn": bob_dn}))
ok(s == 200 and "Bob Example" in text, "directory editor shows bob's entry", text)
s, _, text = b.post("/directory/value", {"dn": bob_dn, "action": "add", "attr": "telephoneNumber", "value": "+1 555 0199"})
ok('value="+1 555 0199"' in text, "added a phone number to bob in the editor", text)
s, _, text = b.post("/directory/value", {"dn": bob_dn, "action": "delete", "attr": "telephoneNumber", "old": "+1 555 0199"})
ok("+1 555 0199" not in text, "removed it again", text)
s, _, text = b.post("/directory/value", {"dn": bob_dn, "action": "add", "attr": "krbTicketFlags", "value": "0"})
ok("not allowed" in text, "Kerberos attributes cannot be written in the editor", text)
s, _, text = b.post("/directory/add", {"ldif": f"dn: ou=services,{BASE_DN}\nobjectClass: organizationalUnit\nou: services\n"})
ok("not allowed" in text, "entries outside people and groups are refused", text)
s, _, text = b.post("/directory/add", {"ldif": f"dn: cn=ldif-group,ou=groups,{BASE_DN}\nobjectClass: posixGroup\ncn: ldif-group\ngidNumber: 29999\n"})
ok("Added cn=ldif-group" in text, "added a group from LDIF", text)
s, _, text = b.post("/directory/delete", {"dn": f"cn=ldif-group,ou=groups,{BASE_DN}", "confirm": "1"})
ok("Deleted cn=ldif-group" in text, "deleted it in the editor", text)

# ---- certificates
s, _, text = b.get("/ca")
ok("Issue a certificate" in text, "certificates page offers issuing", text)
s, _, body = b.post("/ca/issue", {"subject": "web01.example.lan", "sans": "www.example.lan",
                                  "lifetime": "720h", "provisioner_password": "wrong-password"})
ok(isinstance(body, str) and "provisioner password is wrong" in body, "wrong provisioner password refused", body if isinstance(body, str) else "")
s, _, body = b.post("/ca/issue", {"subject": "web01.example.lan", "sans": "www.example.lan, 10.0.0.5",
                                  "lifetime": "720h", "provisioner_password": PROVISIONER_PW})
ok(isinstance(body, bytes), "issued a certificate (zip download)", body if isinstance(body, str) else "")
names = sorted(zipfile.ZipFile(io.BytesIO(body)).namelist())
ok(names == ["root_ca.crt", "web01.example.lan.crt", "web01.example.lan.key"], f"zip holds cert, key and root ({names})")
open(ISSUED_ZIP, "wb").write(body)
s, _, text = b.get("/ca")
ok("<code>web01.example.lan</code>" in text and "www.example.lan" in text and "badge on" in text,
   "issued certificate listed as valid", text)
serial = re.search(r'name="serial" value="([0-9]+)"', text).group(1)
s, _, text = b.post("/ca/revoke", {"serial": serial, "reason": "test", "provisioner_password": PROVISIONER_PW})
ok("Revoked certificate" in text and "badge off" in text, "revoked it", text)
open(ISSUED_ZIP + ".serial", "w").write(serial)

s, _, text = b.post("/logout", {})
ok("Signed out" in text, "signed out")

# ---- self service -----------------------------------------------------------
c = Browser()
s, _, text = sign_in(c, "carol", CAROL_FIRST_PW, new=CAROL_PW)
ok(s == 200 and "My account" in text and "web-ops" in text and "dev" in text,
   "carol signed in after password change and sees her groups", text)
s, _, text = c.post("/account/keys", {"ssh_keys": CAROL_KEY})
ok("SSH keys saved" in text, "carol saved her own SSH key", text)
s, _, text = c.get("/users")
ok(s == 403, "carol cannot open the admin pages")
s, _, text = c.post("/account/password", {"password": "wrong-password-1", "new": "Whatever-12345", "confirm": "Whatever-12345"})
ok("current password is wrong" in text, "password change needs the current password", text)
s, _, text = c.post("/account/password", {"password": CAROL_PW, "new": "Short-Pass-1", "confirm": "Short-Pass-1"})
ok("rejected" in text, "the strict policy (14 characters) is enforced", text)
s, _, text = c.post("/users/carol/enabled", {"enable": "0"})
ok(s == 403, "carol cannot use admin actions")
s, _, text = c.get("/directory")
ok(s == 403, "carol cannot open the directory editor")
s, _, text = c.get("/ca")
ok("Issue a certificate" not in text, "carol cannot issue certificates")
ok("Sign in as carol/admin" not in text, "carol (not in admins) is not offered an admin sign-in")

a = Browser()
s, _, text = sign_in(a, "alice", ALICE_PW)
ok("Sign in as alice/admin" in text, "alice (in admins) is offered the admin sign-in")
s, loc, text = a.post("/switch", {}, follow=False)
s, _, text = a.get(urllib.parse.urlparse(loc).path + "?" + urllib.parse.urlparse(loc).query)
ok('value="alice/admin"' in text, "switching opens the sign-in page for alice/admin", text)
s, _, text = c.post("/account/keys", {"csrf": "forged", "ssh_keys": ""})
ok(s == 400, "forged form token refused")

b = Browser()
s, _, text = b.post("/login", {"principal": "bob", "password": "Bob-Pass-12345"})
ok(s == 401 and "disabled" in text, "disabled bob cannot sign in", text)
print("ok   ui: all checks passed")
