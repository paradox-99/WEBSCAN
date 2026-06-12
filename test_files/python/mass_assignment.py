"""Test file: Mass Assignment + Open Redirect — Python / Flask-SQLAlchemy
Mass Assignment: blindly binding request JSON to ORM model lets attackers
elevate their own privilege (e.g. set is_admin=True).
Open Redirect: res.redirect to unvalidated user URL enables phishing.
Neither is detectable by Bandit.
"""
from flask import Flask, request, redirect, abort
from urllib.parse import urlparse

app = Flask(__name__)

ALLOWED_REDIRECT_HOSTS = {"myapp.com", "www.myapp.com"}


class User:
    """Minimal ORM-like model stub."""
    def __init__(self):
        self.username = ""
        self.email = ""
        self.is_admin = False
        self.password_hash = ""

    def update(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


# ── VULNERABLE (Mass Assignment) ──────────────────────────────────────────────
@app.route("/profile/update_vulnerable", methods=["POST"])
def update_profile_vulnerable():
    """VULNERABLE: all keys from the JSON body are set on the model —
    attacker POSTs {"is_admin": true} to gain admin access."""
    user = User()
    data = request.get_json()
    user.update(**data)          # no field allowlist
    return {"status": "updated", "is_admin": user.is_admin}


# ── SAFE (Mass Assignment) ────────────────────────────────────────────────────
_ALLOWED_FIELDS = {"username", "email"}

@app.route("/profile/update_safe", methods=["POST"])
def update_profile_safe():
    """SAFE: only whitelisted fields are applied to the model."""
    user = User()
    data = request.get_json() or {}
    safe_data = {k: v for k, v in data.items() if k in _ALLOWED_FIELDS}
    user.update(**safe_data)
    return {"status": "updated"}


# ── VULNERABLE (Open Redirect) ────────────────────────────────────────────────
@app.route("/login_redirect_vulnerable")
def login_redirect_vulnerable():
    """VULNERABLE: redirects to any URL supplied in ?next= parameter.
    Attacker sends: /login?next=https://evil.com — victim follows after login."""
    next_url = request.args.get("next", "/dashboard")
    return redirect(next_url)


# ── SAFE (Open Redirect) ──────────────────────────────────────────────────────
@app.route("/login_redirect_safe")
def login_redirect_safe():
    """SAFE: only redirects to paths on the same host or known allowed hosts."""
    next_url = request.args.get("next", "/dashboard")
    parsed = urlparse(next_url)
    if parsed.netloc and parsed.netloc not in ALLOWED_REDIRECT_HOSTS:
        abort(400)
    return redirect(next_url)
