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
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = sys.argv[1].rstrip("/")
CA = sys.argv[2] if len(sys.argv) > 2 else None
ADMIN_FIRST_PW = "change-me-alice-admin"
ADMIN_PW = "Admin-Pass-12345"
CAROL_FIRST_PW = "Carol-First-123"
CAROL_PW = "Carol-Pass-12345"
CAROL_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICarolCarolCarolCarolCarolCarolCarolCarol carol@test"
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
            status, location, text = resp.status, None, resp.read().decode()
        except urllib.error.HTTPError as err:
            status, location, text = err.code, err.headers.get("Location"), err.read().decode()
        if location and follow:
            return self.request(urllib.parse.urlparse(location).path)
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
ok("Sign in" in text, "pages need a sign-in")
s, _, text = b.post("/login", {"principal": "alice/admin", "password": "wrong-password"})
ok(s == 401 and "wrong password" in text, "wrong password refused", text)

# ---- administrator ----------------------------------------------------------
s, _, text = sign_in(b, "alice/admin", ADMIN_FIRST_PW, new=ADMIN_PW)
ok(s == 200 and "<h1>People</h1>" in text and "bob" in text, "alice/admin signed in after password change", text)

s, _, text = b.post("/users/new", {
    "name": "carol", "full_name": "Carol Example", "email": "carol@example.lan",
    "shell": "/bin/sh", "groups": ["web-ops"], "ssh_keys": "",
    "password": CAROL_FIRST_PW, "confirm": CAROL_FIRST_PW})
ok(s == 200 and "Created carol" in text, "created carol with a first password", text)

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
s, _, text = c.post("/users/carol/enabled", {"enable": "0"})
ok(s == 403, "carol cannot use admin actions")
s, _, text = c.post("/account/keys", {"csrf": "forged", "ssh_keys": ""})
ok(s == 400, "forged form token refused")

b = Browser()
s, _, text = b.post("/login", {"principal": "bob", "password": "Bob-Pass-12345"})
ok(s == 401 and "disabled" in text, "disabled bob cannot sign in", text)
print("ok   ui: all checks passed")
