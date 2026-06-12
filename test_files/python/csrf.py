"""Test file: CSRF — Python / Flask"""
from flask import Flask, request, session, abort
import secrets

app = Flask(__name__)
app.secret_key = "dev-secret"


# ── VULNERABLE ────────────────────────────────────────────────────────────────
@app.route("/transfer_vulnerable", methods=["POST"])
def transfer_vulnerable():
    """VULNERABLE: POST endpoint processes funds transfer without CSRF token check."""
    amount = request.form.get("amount")
    destination = request.form.get("destination")
    # No token validation — any site can forge this request
    return f"Transferred {amount} to {destination}"


# ── SAFE ──────────────────────────────────────────────────────────────────────
@app.route("/transfer_safe", methods=["POST"])
def transfer_safe():
    """SAFE: validates CSRF token before processing the transfer."""
    token = request.form.get("csrf_token")
    if not token or token != session.get("csrf_token"):
        abort(403)
    amount = request.form.get("amount")
    destination = request.form.get("destination")
    return f"Transferred {amount} to {destination}"


@app.route("/get_csrf_token")
def get_csrf_token():
    session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]
