import json
import os
import subprocess
from pathlib import Path

_CODE_MAP = {
    # Partial key → vuln type (checked with 'in' against the full code string)
    "Mysqli":                  "SQL Injection",
    "SQLFunctions":            "SQL Injection",
    "EasySQLi":                "SQL Injection",
    "SystemExecFunctions":     "Command Injection",
    "Backtick":                "Command Injection (backtick)",
    "FilesystemFunctions":     "SSRF / Path Traversal",
    "EasyRFI":                 "Remote File Inclusion",
    "EasyXSS":                 "XSS",
    "NoEvals":                 "Code Injection (eval)",
    "PregReplace":             "Code Injection (preg_replace)",
    "Phpinfos":                "Information Disclosure",
    "Obfuscation":             "Obfuscated Code",
    "FringePHPFunctions":      "Unsafe Function",
    "CallbackFunctions":       "Unsafe Callback",
    "BadCorsHeader":           "CORS Misconfiguration",
    "IncludeMismatch":         "File Inclusion",
    "CVE_2007_1581":           "CVE-2007-1581",
}


def _find_phpcs() -> str | None:
    """Return path to phpcs binary, checking system PATH and composer global bin."""
    import shutil
    import os
    candidate = shutil.which("phpcs")
    if candidate:
        return candidate
    composer_bin = os.path.expanduser("~/.config/composer/vendor/bin/phpcs")
    if Path(composer_bin).exists():
        return composer_bin
    return None


def run(filepath: str) -> list[dict]:
    """Run PHPCS with phpcs-security-audit standard on filepath."""
    if not Path(filepath).exists():
        return [{"error": f"File not found: {filepath}"}]

    phpcs_bin = _find_phpcs()
    if phpcs_bin is None:
        return [{"error": "phpcs not installed"}]

    env = os.environ.copy()
    composer_bin = os.path.expanduser("~/.config/composer/vendor/bin")
    env["PATH"] = composer_bin + ":" + env.get("PATH", "")

    try:
        proc = subprocess.run(
            [phpcs_bin, "--standard=Security", "--report=json", filepath],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        # phpcs writes extension errors to stdout (not stderr)
        combined = (proc.stdout + proc.stderr).lower()
        if "xmlwriter" in combined or "simplexml" in combined or "tokenizer" in combined:
            return [{"error": "phpcs requires php-xml extension (sudo apt-get install php-xml)"}]
        if proc.returncode != 0 and not proc.stdout.strip():
            err = (proc.stderr or proc.stdout).strip()
            if err:
                return [{"error": f"phpcs error: {err[:120]}"}]
        raw = proc.stdout.strip()
        if not raw:
            return []
        data = json.loads(raw)
    except FileNotFoundError:
        return [{"error": "phpcs not installed"}]
    except json.JSONDecodeError as exc:
        return [{"error": f"JSON parse error: {exc}"}]

    findings = []
    for fpath, file_data in data.get("files", {}).items():
        for msg in file_data.get("messages", []):
            code = msg.get("source", "")
            vuln_type = next(
                (v for k, v in _CODE_MAP.items() if k in code), code
            )
            findings.append(
                {
                    "code": code,
                    "vuln_type": vuln_type,
                    "severity": msg.get("type", "WARNING"),
                    "line": msg.get("line"),
                    "message": msg.get("message", ""),
                    "filename": fpath,
                }
            )
    return findings
