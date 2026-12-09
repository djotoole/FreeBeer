"""Certificates from step-ca, issued and revoked on an administrator's behalf.

step-ca cannot check a Kerberos sign-in, so each request carries the
provisioner password typed into the form: the UI keeps no CA secret. It is
written to a private temporary file for the one step command and deleted.

step-ca (open source) cannot list what it issued, so the UI records the
certificates issued through it (never their keys) in a small JSON file.
"""
import datetime
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import zipfile

CA_URL = os.environ.get("FREEBEER_CA_URL", "")
ROOT = os.environ.get("FREEBEER_CA_ROOT", "")
PROVISIONER = os.environ.get("FREEBEER_CA_PROVISIONER", "admin")
STATE = os.path.join(os.environ.get("FREEBEER_UI_STATE_DIR", "/var/lib/freebeer-ui/state"),
                     "certificates.json")
LIFETIMES = {"24h": "1 day", "168h": "7 days", "720h": "30 days", "2160h": "90 days"}
DNS_NAME = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
IP = re.compile(r"^[0-9a-fA-F.:]{2,39}$")
SERIAL = re.compile(r"^[0-9]{1,60}$")
_lock = threading.Lock()


class CertError(Exception):
    pass


def available():
    return bool(CA_URL) and bool(ROOT) and os.path.exists(ROOT)


def _step(args, password, workdir):
    pw = os.path.join(workdir, "pw")
    with open(os.open(pw, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(password)
    common = ["--ca-url", CA_URL, "--root", ROOT]
    prov = ["--provisioner", PROVISIONER, "--provisioner-password-file", pw]
    # step stops reading options at the first argument: options come first
    argv = ["step"] + args[0] + common + prov + args[1]
    try:
        p = subprocess.run(argv, cwd=workdir, capture_output=True, text=True, timeout=60,
                           env={"PATH": os.environ["PATH"], "HOME": workdir, "STEPPATH": workdir})
    except subprocess.TimeoutExpired as exc:
        raise CertError("The CA did not answer in time.") from exc
    finally:
        os.unlink(pw)
    if p.returncode != 0:
        err = p.stderr.strip().splitlines()
        detail = next((l for l in err if "password" in l.lower() or "error" in l.lower()), err[-1] if err else "")
        if "decrypt" in detail.lower() or "password" in detail.lower():
            raise CertError("The provisioner password is wrong.")
        raise CertError("step-ca refused: " + detail[:200])
    return p


def _names(subject, sans):
    names = [subject.strip().lower()] + [s.strip().lower() for s in re.split(r"[\s,]+", sans or "") if s.strip()]
    names = list(dict.fromkeys(names))
    for n in names:
        if not (DNS_NAME.match(n) or IP.match(n)):
            raise CertError(f"Not a host name or IP address: {n}")
    return names


def _inspect(path):
    p = subprocess.run(["step", "certificate", "inspect", "--format", "json", path],
                       capture_output=True, text=True, timeout=20)
    data = json.loads(p.stdout)
    ext = data.get("extensions", {})
    san = ext.get("subject_alt_name", {})
    return {
        "serial": data["serial_number"],
        "subject": (data.get("subject", {}).get("common_name") or [""])[0],
        "names": (san.get("dns_names") or []) + (san.get("ip_addresses") or []),
        "not_after": data["validity"]["end"],
    }


def issue(subject, sans, lifetime, password, csr, issued_by):
    """Returns (zip bytes, filename). The key, if made here, is only in the zip."""
    if not available():
        raise CertError("No certificate authority is configured for the UI.")
    if lifetime not in LIFETIMES:
        raise CertError("Choose a lifetime from the list.")
    if not password:
        raise CertError("Enter the provisioner password.")
    work = tempfile.mkdtemp(prefix="cert-")
    try:
        if csr and csr.strip():
            if "BEGIN CERTIFICATE REQUEST" not in csr:
                raise CertError("Paste a PEM certificate request (BEGIN CERTIFICATE REQUEST).")
            with open(os.path.join(work, "req.csr"), "w") as f:
                f.write(csr.strip() + "\n")
            _step((["ca", "sign", "--not-after", lifetime], ["req.csr", "cert.pem"]), password, work)
            key = None
        else:
            names = _names(subject, sans)
            san_args = [a for n in names for a in ("--san", n)]
            _step((["ca", "certificate", "--not-after", lifetime] + san_args,
                   [names[0], "cert.pem", "key.pem"]), password, work)
            with open(os.path.join(work, "key.pem")) as f:
                key = f.read()
        info = _inspect(os.path.join(work, "cert.pem"))
        with open(os.path.join(work, "cert.pem")) as f:
            cert = f.read()
        with open(ROOT) as f:
            root = f.read()
    finally:
        shutil.rmtree(work, ignore_errors=True)

    record = dict(info, issued_by=issued_by, revoked=None,
                  issued_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  key_made_here=key is not None)
    with _lock:
        records = _load()
        records.insert(0, record)
        _save(records)

    buf = io.BytesIO()
    base = re.sub(r"[^a-z0-9.-]", "_", info["subject"] or "certificate")
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{base}.crt", cert)
        if key:
            z.writestr(f"{base}.key", key)
        z.writestr("root_ca.crt", root)
    return buf.getvalue(), f"{base}.zip"


def revoke(serial, password, reason, revoked_by):
    if not SERIAL.match(serial or ""):
        raise CertError("Unknown certificate.")
    if not password:
        raise CertError("Enter the provisioner password.")
    work = tempfile.mkdtemp(prefix="revoke-")
    try:
        token = _step((["ca", "token", "--revoke"], [serial]), password, work).stdout.strip()
        reason = " ".join((reason or "revoked in freebeer-ui").split())[:120]
        p = subprocess.run(["step", "ca", "revoke", "--ca-url", CA_URL, "--root", ROOT,
                            "--token", token, "--reason", reason, serial],
                           capture_output=True, text=True, timeout=60,
                           env={"PATH": os.environ["PATH"], "HOME": work, "STEPPATH": work})
        if p.returncode != 0:
            raise CertError("step-ca refused: " + (p.stderr.strip().splitlines() or [""])[-1][:200])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with _lock:
        records = _load()
        for r in records:
            if r["serial"] == serial:
                r["revoked"] = {"by": revoked_by, "reason": reason,
                                "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        _save(records)


def issued():
    with _lock:
        records = _load()
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for r in records:
        r["expired"] = r["not_after"] < now
    return records


def _load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except FileNotFoundError:
        return []


def _save(records):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(records, f, indent=1)
    os.replace(tmp, STATE)
