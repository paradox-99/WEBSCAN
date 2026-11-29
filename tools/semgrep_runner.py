"""Semgrep: the rule-based cross-check for every language.

ESLint (plus its security plugin) and PHPCS (plus phpcs-security-audit) need
Node or Composer and per-tool set-up, so in practice they were rarely
installed. Semgrep is one `pip install semgrep`, covers Python, JavaScript,
TypeScript and PHP with the same rules engine, and runs once per scan over
every file rather than once per file.

Rules come from the Semgrep registry (`p/default` and `p/php` unless
WEBSCAN_SEMGREP_CONFIG says otherwise; a local rules file or folder works
too). Fetching registry rules needs network access; no code is sent, and
metrics are off.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_CONFIG = "p/default,p/php"
# Files per semgrep invocation: keeps the command line well under ARG_MAX.
_BATCH = 400
_TIMEOUT = int(os.getenv("WEBSCAN_SEMGREP_TIMEOUT", "600"))

_SEVERITY = {"CRITICAL": "HIGH", "ERROR": "HIGH", "HIGH": "HIGH", "WARNING": "MEDIUM",
             "MEDIUM": "MEDIUM", "INFO": "LOW", "LOW": "LOW", "INVENTORY": "LOW",
             "EXPERIMENT": "LOW"}


def find() -> str | None:
    """The semgrep executable: on PATH, or next to this Python (a venv)."""
    exe = shutil.which("semgrep")
    if exe:
        return exe
    beside = Path(sys.executable).parent / "semgrep"
    return str(beside) if beside.exists() else None


def available() -> bool:
    return find() is not None


def configs() -> list[str]:
    raw = os.getenv("WEBSCAN_SEMGREP_CONFIG", DEFAULT_CONFIG)
    return [c.strip() for c in raw.split(",") if c.strip()]


def _label(check_id: str, meta: dict) -> str:
    """A readable name: the rule's vulnerability class, else its id's tail."""
    classes = meta.get("vulnerability_class") or []
    if classes and isinstance(classes, list):
        return str(classes[0]).strip()
    tail = check_id.rsplit(".", 1)[-1]
    return tail.replace("-", " ").replace("_", " ").capitalize()


def _normalise(r: dict) -> dict:
    extra = r.get("extra") or {}
    meta = extra.get("metadata") or {}
    owasp = meta.get("owasp") or []
    if isinstance(owasp, str):
        owasp = [owasp]
    owasp21 = next((o for o in owasp if "2021" in o), owasp[0] if owasp else "")
    check_id = r.get("check_id", "")
    return {
        "line_number": (r.get("start") or {}).get("line"),
        "end_line": (r.get("end") or {}).get("line"),
        "vuln_type": _label(check_id, meta),
        "severity": _SEVERITY.get(str(extra.get("severity", "")).upper(), "MEDIUM"),
        # Semgrep's own confidence in the rule: LOW ones are audit hints.
        "confidence": str(meta.get("confidence") or "MEDIUM").upper(),
        "message": (extra.get("message") or "").strip(),
        "rule_id": check_id.rsplit(".", 1)[-1],
        "check_id": check_id,
        "owasp": owasp21,
        "cwe": (meta.get("cwe") or [""])[0] if isinstance(meta.get("cwe"), list) else meta.get("cwe", ""),
        "fix": extra.get("fix") or "",
    }


def run_batch(files: list[str], on_progress=None) -> tuple[dict[str, list[dict]], str | None]:
    """Run semgrep over `files`. Returns ({abs path: [findings]}, error or None).

    `on_progress(done, total)` is called after each batch of files."""
    exe = find()
    if exe is None:
        return {}, "Semgrep is not installed (pip install semgrep)"
    if not files:
        return {}, None
    base = [exe, "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
            "--no-git-ignore", "--timeout", "20"]
    for c in configs():
        base += ["--config", c]
    by_file: dict[str, list[dict]] = {}
    error = None
    for i in range(0, len(files), _BATCH):
        batch = files[i:i + _BATCH]
        try:
            proc = subprocess.run(base + ["--", *batch], capture_output=True, text=True,
                                  timeout=_TIMEOUT, env={**os.environ, "SEMGREP_SEND_METRICS": "off"})
        except subprocess.TimeoutExpired:
            error = f"Semgrep timed out after {_TIMEOUT}s"
            break
        except OSError as exc:
            error = f"Semgrep could not run: {exc}"
            break
        try:
            data = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            msg = (proc.stderr or "").strip().splitlines()
            error = "Semgrep: " + (msg[-1] if msg else f"exit {proc.returncode}")
            break
        if not data.get("results") and proc.returncode not in (0, 1) and data.get("errors"):
            # Typically: rules could not be fetched (offline) or a bad config.
            first = data["errors"][0]
            error = "Semgrep: " + str(first.get("message") or first.get("type") or "failed")[:200]
            break
        for r in data.get("results", []):
            path = str(Path(r.get("path", "")).resolve())
            by_file.setdefault(path, []).append(_normalise(r))
        if on_progress:
            on_progress(min(i + _BATCH, len(files)), len(files))
    return by_file, error
