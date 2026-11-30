"""Local checks for framework mistakes in templates and settings.

Pattern matches, so they cost nothing and no code leaves the machine. A match
that needs a human to judge it (is this value user input?) is "uncertain".
"""
import re
from pathlib import Path

from core.frameworks import DJANGO, EXPRESS, LARAVEL, NESTJS, NEXTJS, VITE, Layout
from core.paths import is_test_path, leads_outside

_MAX_BYTES = 500_000
_COMMENT = ("#", "//", "*", "/*", "{#", "{{--", "<!--")


def _rule(rule, label, severity, confidence, pattern, files, message, fix):
    return {"rule": rule, "label": label, "severity": severity, "confidence": confidence,
            "pattern": re.compile(pattern), "files": re.compile(files),
            "message": message, "fix": fix}


_SCRIPT_FILE = r"\.[cm]?[jt]s$"
_SERVER = [
    _rule("node-cors-any-origin", "Cross-origin requests allowed from any site", "Low",
          "uncertain", r"\bcors\(\s*\)|\benableCors\(\s*\)|\borigin\s*:\s*true\b",
          _SCRIPT_FILE,
          "Any website can call this server from a visitor's browser. That matters if it "
          "returns private data or accepts cookies.",
          "List the origins that may call it."),
    _rule("node-tls-off", "TLS certificate checking turned off", "Medium", "likely",
          r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[^=\n]*=\s*['\"]?0",
          r"(\.[cm]?[jt]s|\.env[^/]*)$",
          "Connections accept any certificate, so they can be intercepted.",
          "Remove the option and trust the right certificate authority instead."),
]
_VITE_RULES = [
    _rule("vite-raw-html", "Raw HTML in a component", "Medium", "uncertain",
          r"(?:dangerouslySetInnerHTML|\bv-html\s*=|\{@html\b)(?!.*(?:sanitize|DOMPurify))",
          r"\.(?:[jt]sx|vue|svelte)$",
          "The HTML is inserted without escaping. If it can contain user input, this is "
          "cross-site scripting.",
          "Render it as text, or sanitise it first (for example with DOMPurify)."),
    _rule("vite-public-secret", "Secret exposed to the browser", "High", "likely",
          r"\bVITE_\w*(?:SECRET|PRIVATE|PASSWORD)\w*",
          r"(\.[cm]?[jt]sx?|\.vue|\.svelte|\.env[^/]*)$",
          "Variables starting with VITE_ are built into the JavaScript every visitor "
          "downloads.",
          "Keep the value on the server and call it through your own API."),
]

_RULES = {
    EXPRESS: _SERVER,
    NESTJS: _SERVER,
    VITE: _VITE_RULES,
    DJANGO: [
        _rule("django-safe-filter", "Unescaped template output (|safe)", "Medium", "uncertain",
              r"\{\{[^}]*\|\s*safe\b|\{%\s*autoescape\s+off", r"\.html$",
              "Escaping is turned off here. If the value can contain user input, this is "
              "cross-site scripting.",
              "Remove |safe, or sanitise the value on the server before marking it safe."),
        _rule("django-debug", "DEBUG is on", "Medium", "likely",
              r"^DEBUG\s*=\s*True\b", r"(^|/)settings[^/]*\.py$|(^|/)settings/[^/]+\.py$",
              "With DEBUG on, error pages show source code, settings and queries.",
              "Read DEBUG from the environment and default it to False."),
        _rule("django-allowed-hosts", "Any Host header accepted", "Medium", "likely",
              r"^ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]",
              r"(^|/)settings[^/]*\.py$|(^|/)settings/[^/]+\.py$",
              "ALLOWED_HOSTS = ['*'] turns off Host header validation, which allows forged "
              "links such as poisoned password resets.",
              "List the host names this site is served on."),
        _rule("django-csrf-exempt", "CSRF protection turned off", "Medium", "uncertain",
              r"^\s*@(?:method_decorator\(\s*)?csrf_exempt\b|=\s*csrf_exempt\(", r"\.py$",
              "This view accepts requests without a CSRF token. That is only safe if it "
              "does not rely on the browser's cookies to know who is calling.",
              "Remove csrf_exempt, or authenticate the request with a token or signature."),
    ],
    LARAVEL: [
        _rule("blade-unescaped", "Unescaped Blade output ({!! !!})", "Medium", "uncertain",
              r"\{!!(?!\s*(?:csrf_field|method_field)\()(?!\s*['\"][^'\"$]*['\"]\s*!!\}).+?!!\}",
              r"\.blade\.php$",
              "{!! !!} prints without escaping. If the value can contain user input, this is "
              "cross-site scripting.",
              "Use {{ }}, or sanitise the HTML before printing it."),
        _rule("laravel-debug", "Debug mode is hard-coded on", "Medium", "likely",
              r"['\"]debug['\"]\s*=>\s*true\b", r"^config/app\.php$",
              "Debug pages show source code, environment values and queries.",
              "Use env('APP_DEBUG', false)."),
        _rule("laravel-csrf-except", "Routes excluded from CSRF protection", "Medium", "uncertain",
              r"validateCsrfTokens\(\s*except\s*:",
              r"^bootstrap/app\.php$",
              "These routes accept requests without a CSRF token.",
              "Keep only routes that authenticate callers another way, such as webhooks."),
    ],
    NEXTJS: [
        _rule("react-inner-html", "Raw HTML in a component", "Medium", "uncertain",
              r"dangerouslySetInnerHTML(?!.*(?:sanitize|DOMPurify))", r"\.[jt]sx$",
              "The HTML is inserted without escaping. If it can contain user input, this is "
              "cross-site scripting.",
              "Render it as text, or sanitise it first (for example with DOMPurify)."),
        _rule("next-public-secret", "Secret exposed to the browser", "High", "likely",
              r"\bNEXT_PUBLIC_\w*(?:SECRET|PRIVATE|PASSWORD)\w*", r"(\.[cm]?[jt]sx?|\.env[^/]*)$",
              "Variables starting with NEXT_PUBLIC_ are built into the JavaScript every "
              "visitor downloads.",
              "Drop the NEXT_PUBLIC_ prefix and use the value only on the server."),
    ],
}


def scan(layouts: list[Layout], skip_dirs: set[str], include_tests: bool
         ) -> dict[str, list[dict]]:
    """{absolute path: hits}, shaped like the other rule-based scanners' hits."""
    out: dict[str, list[dict]] = {}
    for layout in layouts:
        for folder, framework in layout.found:
            base = layout.root / folder
            nested = [layout.root / other for other, name in layout.found
                      if name == framework and layout.root / other != base
                      and (layout.root / other).is_relative_to(base)]
            for path in sorted(base.rglob("*")):
                if any(path.is_relative_to(n) for n in nested):
                    continue
                rel = path.relative_to(base).as_posix()
                rules = [r for r in _RULES[framework] if r["files"].search(rel)]
                if not rules or skip_dirs & set(rel.split("/")[:-1]):
                    continue
                if leads_outside(path, layout.root) or layout.generated(path) or (not include_tests and is_test_path(rel)):
                    continue
                try:
                    if not path.is_file() or path.stat().st_size > _MAX_BYTES:
                        continue
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                key = str(path.resolve())
                for number, line in enumerate(lines, start=1):
                    if line.lstrip().startswith(_COMMENT):
                        continue
                    for r in rules:
                        if r["pattern"].search(line):
                            out.setdefault(key, []).append({
                                "tool": "Framework", "rule": r["rule"], "label": r["label"],
                                "severity": r["severity"], "confidence": r["confidence"],
                                "message": r["message"], "fix": r["fix"], "line": number,
                                "file": key, "exact_line": True,
                            })
    return out
