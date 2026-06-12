"""Test file: XSS — Python / Flask"""
from flask import Flask, request, Response
from markupsafe import escape

app = Flask(__name__)


# ── VULNERABLE ────────────────────────────────────────────────────────────────
@app.route("/greet_vulnerable")
def greet_vulnerable():
    """VULNERABLE: user input reflected directly into HTML without escaping."""
    name = request.args.get("name", "")
    html = "<h1>Hello, " + name + "</h1>"
    return Response(html, mimetype="text/html")


# ── SAFE ──────────────────────────────────────────────────────────────────────
@app.route("/greet_safe")
def greet_safe():
    """SAFE: input escaped with markupsafe.escape before embedding in HTML."""
    name = request.args.get("name", "")
    html = f"<h1>Hello, {escape(name)}</h1>"
    return Response(html, mimetype="text/html")
