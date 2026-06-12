import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

_RULE_MAP = {
    "security/detect-non-literal-fs-filename": "Path Traversal",
    "security/detect-object-injection": "Prototype Pollution / IDOR",
    "security/detect-non-literal-regexp": "RegExp Injection",
    "security/detect-unsafe-regex": "ReDoS",
    "security/detect-buffer-noassert": "Buffer Overflow",
    "security/detect-child-process": "Command Injection",
    "security/detect-disable-mustache-escape": "XSS via Template",
    "security/detect-eval-with-expression": "Code Injection (eval)",
    "security/detect-new-buffer": "Buffer Overflow",
    "security/detect-no-csrf-before-method-override": "CSRF",
    "security/detect-possible-timing-attacks": "Timing Attack",
    "security/detect-pseudoRandomBytes": "Weak Randomness",
    "security/detect-non-literal-require": "Code Injection",
    "security/detect-sql-injection": "SQL Injection",
    "no-eval": "Code Injection (eval)",
}

_NVM_BIN = os.path.expanduser("~/.nvm/versions/node/v22.21.0/bin")
_PLUGIN_PATH = os.path.expanduser(
    "~/.nvm/versions/node/v22.21.0/lib/node_modules/eslint-plugin-security/index.js"
)


def _find_eslint() -> str | None:
    candidate = shutil.which("eslint")
    if candidate:
        return candidate
    nvm_eslint = os.path.join(_NVM_BIN, "eslint")
    if Path(nvm_eslint).exists():
        return nvm_eslint
    return None


def _make_config(plugin_path: str) -> str:
    """Generate an ESLint v9/v10 flat config that loads the security plugin by path."""
    return f"""\
import {{ createRequire }} from "module";
const require = createRequire(import.meta.url);
const security = require("{plugin_path}");

export default [
  security.configs.recommended,
  {{
    rules: {{
      "security/detect-child-process": "warn",
      "security/detect-non-literal-fs-filename": "warn",
      "security/detect-eval-with-expression": "warn",
      "security/detect-no-csrf-before-method-override": "warn",
      "security/detect-possible-timing-attacks": "warn",
      "security/detect-unsafe-regex": "warn",
      "security/detect-pseudoRandomBytes": "warn",
      "security/detect-non-literal-require": "warn",
      "security/detect-object-injection": "off",
    }},
  }},
];
"""


def run(filepath: str) -> list[dict]:
    """Run ESLint with eslint-plugin-security on filepath."""
    if not Path(filepath).exists():
        return [{"error": f"File not found: {filepath}"}]

    eslint_bin = _find_eslint()
    if eslint_bin is None:
        return [{"error": "eslint not installed"}]

    if not Path(_PLUGIN_PATH).exists():
        return [{"error": "eslint-plugin-security not installed (npm install -g eslint-plugin-security)"}]

    abs_filepath = str(Path(filepath).resolve())
    file_dir = str(Path(filepath).resolve().parent)

    with tempfile.TemporaryDirectory() as tmpdir:
        cfg_path = Path(tmpdir) / "eslint.config.mjs"
        cfg_path.write_text(_make_config(_PLUGIN_PATH))

        env = os.environ.copy()
        env["PATH"] = _NVM_BIN + ":" + env.get("PATH", "")

        try:
            proc = subprocess.run(
                [eslint_bin, "--config", str(cfg_path), "-f", "json", abs_filepath],
                capture_output=True,
                text=True,
                timeout=60,
                env=env,
                cwd=file_dir,  # run from the file's directory so it's within base path
            )
            raw = proc.stdout.strip()
            if not raw:
                stderr = proc.stderr.strip()
                return [{"error": f"eslint no output: {stderr[:200]}"}]
            data = json.loads(raw)
        except FileNotFoundError:
            return [{"error": "eslint not installed"}]
        except json.JSONDecodeError as exc:
            return [{"error": f"JSON parse error: {exc}; stderr={proc.stderr[:100]}"}]

    findings = []
    for file_result in data:
        for msg in file_result.get("messages", []):
            rule_id = msg.get("ruleId") or ""
            findings.append(
                {
                    "rule_id": rule_id,
                    "vuln_type": _RULE_MAP.get(rule_id, rule_id),
                    "severity": "HIGH" if msg.get("severity") == 2 else "MEDIUM",
                    "line": msg.get("line"),
                    "message": msg.get("message", ""),
                    "filename": file_result.get("filePath", filepath),
                }
            )
    return findings
