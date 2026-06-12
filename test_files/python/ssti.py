"""Test file: Server-Side Template Injection (SSTI) — Python / Jinja2
CVE pattern: render_template_string with unsanitized user input → RCE
Not detectable by Bandit (no rule for render_template_string misuse)
"""
from flask import Flask, request, render_template_string

app = Flask(__name__)


# ── VULNERABLE ────────────────────────────────────────────────────────────────
@app.route("/greet_vulnerable")
def greet_vulnerable():
    """VULNERABLE: user-controlled name is rendered as a Jinja2 template.
    Payload: ?name={{config}} leaks app config.
    Payload: ?name={{''.__class__.__mro__[1].__subclasses__()}} gives RCE chain.
    """
    name = request.args.get("name", "World")
    template = f"<h1>Hello {name}!</h1>"
    return render_template_string(template)


# ── SAFE ──────────────────────────────────────────────────────────────────────
@app.route("/greet_safe")
def greet_safe():
    """SAFE: user input passed as a variable to the template context, never
    embedded in the template string itself — Jinja2 auto-escapes it."""
    name = request.args.get("name", "World")
    return render_template_string("<h1>Hello {{ name }}!</h1>", name=name)
