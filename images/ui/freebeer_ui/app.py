"""freebeer-ui: a small web front end for FreeBeer people and groups.

Sign in as "<user>" for self-service (password, SSH keys) or "<user>/admin"
to manage people and groups. Every change runs with the signed-in person's
own Kerberos ticket; the UI has no account or privileges of its own.
"""
import functools
import hmac
import os
import secrets

from flask import (Flask, abort, flash, redirect, render_template, request,
                   session, url_for)

from . import directory, krb
from .directory import Directory, DirectoryError
from .krb import KerberosError, PasswordExpired

app = Flask(__name__)
# Sessions die with the process, as do the credential caches they point to.
app.secret_key = secrets.token_bytes(32)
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
        except (DirectoryError, KerberosError) as exc:
            flash(str(exc), "error")
            return redirect(request.referrer or url_for("index"))
    return inner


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
        return render_template("login.html")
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
                                form.get("shell"), form.get("ssh_keys"))
                d.set_memberships(name, form.getlist("groups"))
            krb.add_principal(session["cc"], name, password or None, dn=dn)
        except (DirectoryError, KerberosError) as exc:
            flash(str(exc), "error")
            return render_template("user_form.html", user=None, form=form, groups=groups,
                                   member_of=form.getlist("groups")), 400
        flash(f"Created {name}." + ("" if password else
              " Set a password before they can sign in."), "ok")
        return redirect(url_for("user_edit", name=name))
    return render_template("user_form.html", user=None, form={}, groups=groups,
                           member_of=[], default_shell=directory.DEFAULT_SHELL)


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
                          form.get("shell"), form.get("ssh_keys"))
            d.set_memberships(name, form.getlist("groups"))
            flash(f"Saved {name}.", "ok")
            return redirect(url_for("user_edit", name=name))
    user["admin"] = bool(krb.principals(session["cc"], f"{name}/admin"))
    member_of = [g["name"] for g in groups if name in g["members"]]
    return render_template("user_form.html", user=user, form={}, groups=groups,
                           member_of=member_of)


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


# ---- certificate authority --------------------------------------------------

@app.get("/ca")
@signed_in()
def ca():
    fingerprint = ""
    if SITE["ca_root"] and os.path.exists(SITE["ca_root"]):
        p = krb._run(["step", "certificate", "fingerprint", SITE["ca_root"]])
        fingerprint = p.stdout.strip()
    return render_template("ca.html", fingerprint=fingerprint)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", title="Not allowed",
                           text="This page is for administrators: sign in as <user>/admin."), 403


@app.errorhandler(400)
def bad_request(_):
    return render_template("error.html", title="Bad request",
                           text="The form expired or was incomplete. Go back, reload and try again."), 400
