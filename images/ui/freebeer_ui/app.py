"""freebeer-ui: a small web front end for FreeBeer people and groups.

Sign in as "<user>" for self-service (password, SSH keys) or "<user>/admin"
to manage people and groups. Every change runs with the signed-in person's
own Kerberos ticket; the UI has no account or privileges of its own.
"""
import functools
import hmac
import os
import secrets

from flask import (Flask, Response, abort, flash, redirect, render_template,
                   request, session, url_for)

from . import certs, directory, krb
from .certs import CertError
from .directory import Browser, Directory, DirectoryError
from .krb import KerberosError, PasswordExpired

app = Flask(__name__)
# Sessions die with the process, as do the credential caches they point to.
app.secret_key = secrets.token_bytes(32)
app.jinja_env.tests["startingwith"] = lambda value, prefix: str(value).startswith(prefix)
app.config.update(
    SESSION_COOKIE_NAME="freebeer",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("FREEBEER_UI_INSECURE_HTTP") != "1",
    SESSION_COOKIE_SAMESITE="Strict",
    MAX_CONTENT_LENGTH=64 * 1024,
)
SITE = {
    "realm": krb.REALM,
    "domain": os.environ.get("FREEBEER_DOMAIN", ""),
    "ca_url": os.environ.get("FREEBEER_CA_URL", ""),
    "ca_root": os.environ.get("FREEBEER_CA_ROOT", ""),
}


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


@app.context_processor
def template_globals():
    return {"site": SITE, "me": session.get("principal"), "is_admin": is_admin(),
            "csrf": session.get("csrf", "")}


# ---- sessions ---------------------------------------------------------------

def is_admin():
    return session.get("principal", "").endswith("/admin")


def start_session(principal, ccache):
    old = session.get("cc")
    session.clear()
    krb.drop_ccache(old)
    session.update(principal=principal, cc=ccache, csrf=secrets.token_urlsafe(24))


def end_session():
    krb.drop_ccache(session.get("cc"))
    session.clear()


@app.before_request
def check_csrf():
    if request.method == "POST" and request.endpoint not in ("login", "login_expired"):
        token = request.form.get("csrf", "")
        if not session.get("csrf") or not hmac.compare_digest(token, session["csrf"]):
            abort(400)


def signed_in(admin=False):
    def wrap(view):
        @functools.wraps(view)
        def inner(*args, **kwargs):
            if not session.get("principal") or not krb.valid(session.get("cc")):
                end_session()
                flash("Please sign in.", "info")
                return redirect(url_for("login"))
            if admin and not is_admin():
                abort(403)
            return view(*args, **kwargs)
        return inner
    return wrap


def ldap():
    return Directory(session["cc"])


def errors(view):
    """Show directory and Kerberos errors as a message on the same page."""
    @functools.wraps(view)
    def inner(*args, **kwargs):
        try:
            return view(*args, **kwargs)
        except (DirectoryError, KerberosError, CertError) as exc:
            flash(str(exc), "error")
            return redirect(request.referrer or url_for("index"))
    return inner


def person_extra(form):
    return {f: form.get(f, "") for f in directory.TEXT_FIELDS}


# ---- sign in ----------------------------------------------------------------

@app.get("/healthz")
def healthz():
    return "ok\n", 200, {"Content-Type": "text/plain"}


@app.get("/")
def index():
    if not session.get("principal"):
        return redirect(url_for("login"))
    return redirect(url_for("users" if is_admin() else "account"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        wanted = request.args.get("principal", "")
        return render_template("login.html",
                               principal=wanted if krb.PRINCIPAL.match(wanted) else "")
    principal = request.form.get("principal", "").strip().lower()
    password = request.form.get("password", "")
    krb.sweep_ccaches()
    try:
        ccache = krb.login(principal, password)
    except PasswordExpired as exc:
        session.clear()
        session["expired"] = principal
        flash(str(exc), "info")
        return redirect(url_for("login_expired"))
    except KerberosError as exc:
        flash(str(exc), "error")
        return render_template("login.html", principal=principal), 401
    start_session(principal, ccache)
    return redirect(url_for("index"))


@app.route("/login/expired", methods=["GET", "POST"])
def login_expired():
    principal = session.get("expired")
    if not principal:
        return redirect(url_for("login"))
    if request.method == "POST":
        new = request.form.get("new", "")
        try:
            krb.check_new_password(new, request.form.get("confirm", ""))
            ccache = krb.login(principal, request.form.get("password", ""), new_password=new)
        except KerberosError as exc:
            flash(str(exc), "error")
        else:
            start_session(principal, ccache)
            flash("Password changed. You are signed in.", "ok")
            return redirect(url_for("index"))
    return render_template("expired.html", principal=principal)


@app.post("/switch")
def switch():
    """Sign out and offer the sign-in page for the other principal of this person."""
    me = session.get("principal", "")
    other = me.split("/")[0] if me.endswith("/admin") else f"{me}/admin"
    end_session()
    flash(f"Sign in as {other}." if me else "Please sign in.", "info")
    return redirect(url_for("login", principal=other if me else None))


@app.post("/logout")
def logout():
    end_session()
    flash("Signed out.", "info")
    return redirect(url_for("login"))


# ---- self service -----------------------------------------------------------

@app.get("/account")
@signed_in()
@errors
def account():
    principal = session["principal"]
    user = None
    if not is_admin():
        with ldap() as d:
            user = d.user(principal)
            user["groups"] = d.groups_of(principal)
            user["in_admins"] = "admins" in user["groups"]
    return render_template("account.html", user=user)


@app.post("/account/password")
@signed_in()
@errors
def account_password():
    new = request.form.get("new", "")
    krb.check_new_password(new, request.form.get("confirm", ""))
    krb.change_password(session["principal"], request.form.get("password", ""), new)
    flash("Password changed.", "ok")
    return redirect(url_for("account"))


@app.post("/account/keys")
@signed_in()
@errors
def account_keys():
    if is_admin():
        abort(400)
    with ldap() as d:
        d.set_ssh_keys(session["principal"], request.form.get("ssh_keys", ""))
    flash("SSH keys saved.", "ok")
    return redirect(url_for("account"))


# ---- people (admins) --------------------------------------------------------

@app.get("/users")
@signed_in(admin=True)
@errors
def users():
    with ldap() as d:
        people = d.users()
        groups = d.groups()
    admins = {p.split("/")[0] for p in krb.principals(session["cc"], "*/admin")}
    for u in people:
        u["groups"] = [g["name"] for g in groups if u["name"] in g["members"]]
        u["admin"] = u["name"] in admins
    return render_template("users.html", users=people)


@app.route("/users/new", methods=["GET", "POST"])
@signed_in(admin=True)
@errors
def user_new():
    with ldap() as d:
        groups = d.groups()
    form = request.form
    if request.method == "POST":
        name = form.get("name", "").strip()
        password = form.get("password", "")
        try:
            if password:
                krb.check_new_password(password, form.get("confirm", ""))
            with ldap() as d:
                dn = d.add_user(name, form.get("full_name"), form.get("email", ""),
                                form.get("shell"), form.get("ssh_keys"),
                                uid=form.get("uid") or None,
                                primary_group=form.get("primary_group", ""),
                                home=form.get("home", ""), extra=person_extra(form))
                d.set_memberships(name, form.getlist("groups"))
            krb.add_principal(session["cc"], name, password or None, dn=dn)
            if form.get("expires"):
                krb.set_expiry(session["cc"], name, form["expires"])
            if form.get("policy"):
                krb.set_policy(session["cc"], name, form["policy"])
        except (DirectoryError, KerberosError) as exc:
            flash(str(exc), "error")
            return render_template("user_form.html", user=None, form=form, groups=groups,
                                   member_of=form.getlist("groups"), krbinfo=None,
                                   policies=_policy_names()), 400
        flash(f"Created {name}." + ("" if password else
              " Set a password before they can sign in."), "ok")
        return redirect(url_for("user_edit", name=name))
    return render_template("user_form.html", user=None, form={}, groups=groups,
                           member_of=[], default_shell=directory.DEFAULT_SHELL,
                           krbinfo=None, policies=_policy_names())


def _policy_names():
    try:
        return [p["name"] for p in krb.policies(session["cc"])]
    except KerberosError:
        return []


@app.route("/users/<name>", methods=["GET", "POST"])
@signed_in(admin=True)
@errors
def user_edit(name):
    with ldap() as d:
        user = d.user(name)
        groups = d.groups()
        if request.method == "POST":
            form = request.form
            d.update_user(name, form.get("full_name"), form.get("email", ""),
                          form.get("shell"), form.get("ssh_keys"), home=form.get("home", ""),
                          primary_group=form.get("primary_group"), extra=person_extra(form))
            d.set_memberships(name, form.getlist("groups"))
            flash(f"Saved {name}.", "ok")
            return redirect(url_for("user_edit", name=name))
    user["admin"] = bool(krb.principals(session["cc"], f"{name}/admin"))
    member_of = [g["name"] for g in groups if name in g["members"]]
    user["primary_group"] = next((g["name"] for g in groups if g["gid"] == user["gid"]), "")
    krbinfo = krb.principal_info(session["cc"], name) if user["has_principal"] else None
    return render_template("user_form.html", user=user, form={}, groups=groups,
                           member_of=member_of, krbinfo=krbinfo, policies=_policy_names())


@app.post("/users/<name>/kerberos")
@signed_in(admin=True)
@errors
def user_kerberos(name):
    krb.set_expiry(session["cc"], name, request.form.get("expires", "").strip())
    krb.set_policy(session["cc"], name, request.form.get("policy", ""))
    flash(f"Saved account settings for {name}.", "ok")
    return redirect(url_for("user_edit", name=name))


def _not_myself(name):
    if session["principal"].split("/")[0] == name:
        raise KerberosError("You cannot do this to your own account.")


@app.post("/users/<name>/password")
@signed_in(admin=True)
@errors
def user_password(name):
    password = request.form.get("password", "")
    krb.check_new_password(password, request.form.get("confirm", ""))
    with ldap() as d:
        user = d.user(name)
    if user["has_principal"]:
        krb.reset_password(session["cc"], name, password)
    else:
        krb.add_principal(session["cc"], name, password, dn=user["dn"])
    flash(f"New password set for {name}; they must change it at next sign-in.", "ok")
    return redirect(url_for("user_edit", name=name))


@app.post("/users/<name>/enabled")
@signed_in(admin=True)
@errors
def user_enabled(name):
    _not_myself(name)
    enable = request.form.get("enable") == "1"
    krb.set_enabled(session["cc"], name, enable)
    if not enable and krb.principals(session["cc"], f"{name}/admin"):
        krb.set_enabled(session["cc"], f"{name}/admin", False)
    elif enable and krb.principals(session["cc"], f"{name}/admin"):
        krb.set_enabled(session["cc"], f"{name}/admin", True)
    flash(f"{name} is now {'enabled' if enable else 'disabled'}.", "ok")
    return redirect(url_for("user_edit", name=name))


@app.post("/users/<name>/admin")
@signed_in(admin=True)
@errors
def user_admin(name):
    _not_myself(name)
    with ldap() as d:
        d.user(name)
    if request.form.get("grant") == "1":
        password = request.form.get("password", "")
        krb.check_new_password(password, request.form.get("confirm", ""))
        krb.add_principal(session["cc"], f"{name}/admin", password)
        flash(f"{name}/admin created; it must change its password at first sign-in.", "ok")
    else:
        krb.delete_principal(session["cc"], f"{name}/admin")
        flash(f"{name}/admin removed.", "ok")
    return redirect(url_for("user_edit", name=name))


@app.post("/users/<name>/delete")
@signed_in(admin=True)
@errors
def user_delete(name):
    _not_myself(name)
    if request.form.get("confirm_name") != name:
        raise DirectoryError(f"Type {name} to confirm.")
    if krb.principals(session["cc"], f"{name}/admin"):
        krb.delete_principal(session["cc"], f"{name}/admin")
    with ldap() as d:
        user = d.user(name)
    if user["has_principal"]:
        krb.delete_principal(session["cc"], name)
    with ldap() as d:
        d.delete_user(name)
    flash(f"Deleted {name}.", "ok")
    return redirect(url_for("users"))


# ---- groups (admins) --------------------------------------------------------

@app.get("/groups")
@signed_in(admin=True)
@errors
def groups():
    with ldap() as d:
        return render_template("groups.html", groups=d.groups())


@app.route("/groups/new", methods=["GET", "POST"])
@signed_in(admin=True)
@errors
def group_new():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        try:
            with ldap() as d:
                d.add_group(name, request.form.get("description", ""))
        except DirectoryError as exc:
            flash(str(exc), "error")
            return render_template("group_form.html", group=None, form=request.form,
                                   users=[]), 400
        flash(f"Created group {name}.", "ok")
        return redirect(url_for("group_edit", name=name))
    return render_template("group_form.html", group=None, form={}, users=[])


@app.route("/groups/<name>", methods=["GET", "POST"])
@signed_in(admin=True)
@errors
def group_edit(name):
    with ldap() as d:
        if request.method == "POST":
            d.update_group(name, request.form.get("description", ""),
                           request.form.getlist("members"))
            flash(f"Saved group {name}.", "ok")
            return redirect(url_for("group_edit", name=name))
        return render_template("group_form.html", group=d.group(name), form={},
                               users=d.users())


@app.post("/groups/<name>/delete")
@signed_in(admin=True)
@errors
def group_delete(name):
    if request.form.get("confirm_name") != name:
        raise DirectoryError(f"Type {name} to confirm.")
    with ldap() as d:
        d.delete_group(name)
    flash(f"Deleted group {name}.", "ok")
    return redirect(url_for("groups"))


# ---- password policies (admins) ----------------------------------------------

@app.route("/policies", methods=["GET", "POST"])
@signed_in(admin=True)
@errors
def policies():
    if request.method == "POST":
        f = request.form
        new = f.get("new") == "1"
        krb.save_policy(session["cc"], f.get("name", "").strip(), f.get("minlength"),
                        f.get("minclasses"), f.get("history"), f.get("maxlife_days"),
                        f.get("maxfailure"), new)
        flash(f"{'Created' if new else 'Saved'} policy {f.get('name')}.", "ok")
        return redirect(url_for("policies"))
    return render_template("policies.html", policies=krb.policies(session["cc"]))


@app.post("/policies/<name>/delete")
@signed_in(admin=True)
@errors
def policy_delete(name):
    krb.delete_policy(session["cc"], name)
    flash(f"Deleted policy {name}.", "ok")
    return redirect(url_for("policies"))


# ---- directory editor (admins) ------------------------------------------------

def _dn():
    return request.values.get("dn") or directory.BASE_DN


@app.get("/directory")
@signed_in(admin=True)
@errors
def browse():
    dn = _dn()
    with Browser(session["cc"]) as b:
        entry = b.entry(dn)
        children = b.children(dn)
    parts = dn.split(",")
    base_len = len(directory.BASE_DN.split(","))
    crumbs = [(",".join(parts[i:]), parts[i]) for i in range(len(parts) - base_len, -1, -1)]
    return render_template("directory.html", entry=entry, children=children, crumbs=crumbs,
                           at_base=dn.lower() == directory.BASE_DN.lower())


@app.post("/directory/value")
@signed_in(admin=True)
@errors
def browse_value():
    f, dn = request.form, _dn()
    with Browser(session["cc"]) as b:
        action = f.get("action")
        if action == "add":
            b.add_value(dn, f.get("attr", "").strip(), f.get("value", ""))
        elif action == "replace":
            b.replace_value(dn, f.get("attr", ""), f.get("old", ""), f.get("value", ""))
        elif action == "delete":
            b.delete_value(dn, f.get("attr", ""), f.get("old", ""))
        else:
            abort(400)
    flash(f"Updated {f.get('attr')}.", "ok")
    return redirect(url_for("browse", dn=dn))


@app.post("/directory/delete")
@signed_in(admin=True)
@errors
def browse_delete():
    dn = _dn()
    if request.form.get("confirm") != "1":
        raise DirectoryError("Tick the box to confirm.")
    with Browser(session["cc"]) as b:
        b.delete_entry(dn)
    flash(f"Deleted {dn}.", "ok")
    return redirect(url_for("browse", dn=dn.split(",", 1)[1]))


@app.post("/directory/add")
@signed_in(admin=True)
@errors
def browse_add():
    with Browser(session["cc"]) as b:
        added = b.add_ldif(request.form.get("ldif", ""))
    flash("Added " + ", ".join(added) + ".", "ok")
    return redirect(url_for("browse", dn=added[0]))


# ---- certificate authority --------------------------------------------------

@app.post("/ca/issue")
@signed_in(admin=True)
@errors
def ca_issue():
    f = request.form
    data, filename = certs.issue(f.get("subject", ""), f.get("sans", ""), f.get("lifetime", ""),
                                 f.get("provisioner_password", ""), f.get("csr", ""),
                                 session["principal"])
    return Response(data, mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.post("/ca/revoke")
@signed_in(admin=True)
@errors
def ca_revoke():
    f = request.form
    certs.revoke(f.get("serial", ""), f.get("provisioner_password", ""), f.get("reason", ""),
                 session["principal"])
    flash(f"Revoked certificate {f.get('serial', '')[:12]}...; it can no longer be renewed.", "ok")
    return redirect(url_for("ca"))


@app.get("/ca")
@signed_in()
def ca():
    fingerprint = ""
    if SITE["ca_root"] and os.path.exists(SITE["ca_root"]):
        p = krb._run(["step", "certificate", "fingerprint", SITE["ca_root"]])
        fingerprint = p.stdout.strip()
    return render_template("ca.html", fingerprint=fingerprint, available=certs.available(),
                           issued=certs.issued() if is_admin() else [],
                           lifetimes=certs.LIFETIMES, provisioner=certs.PROVISIONER)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", title="Not allowed",
                           text="This page is for administrators: sign in as <user>/admin."), 403


@app.errorhandler(400)
def bad_request(_):
    return render_template("error.html", title="Bad request",
                           text="The form expired or was incomplete. Go back, reload and try again."), 400
