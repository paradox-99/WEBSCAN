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

def _nvm_bin_dirs() -> list[str]:
    """Every installed nvm Node version's bin directory, newest first."""
    root = Path(os.path.expanduser("~/.nvm/versions/node"))
    if not root.is_dir():
        return []
    try:
        versions = sorted((d for d in root.iterdir() if d.is_dir()), reverse=True)
    except OSError:
        return []
    return [str(d / "bin") for d in versions]


def _node_bin_dirs() -> list[str]:
    """Candidate directories that may hold the eslint binary."""
    dirs = _nvm_bin_dirs()
    dirs += ["/usr/local/bin", "/usr/bin", os.path.expanduser("~/.npm-global/bin")]
    return [d for d in dirs if Path(d).is_dir()]


_NVM_BIN = os.pathsep.join(_node_bin_dirs())


def _find_eslint() -> str | None:
    candidate = shutil.which("eslint")
    if candidate:
        return candidate
    for bin_dir in _node_bin_dirs():
        candidate = Path(bin_dir) / "eslint"
        if candidate.exists():
            return str(candidate)
    return None


def _global_node_modules() -> list[str]:
    """Global node_modules roots, discovered rather than hardcoded."""
    roots: list[str] = []
    npm = shutil.which("npm")
    if npm:
        try:
            proc = subprocess.run([npm, "root", "-g"], capture_output=True,
                                  text=True, timeout=15)
            out = proc.stdout.strip()
            if out:
                roots.append(out)
        except Exception:
            pass
    for bin_dir in _node_bin_dirs():
        roots.append(str(Path(bin_dir).parent / "lib" / "node_modules"))
    roots += ["/usr/local/lib/node_modules", "/usr/lib/node_modules",
              os.path.expanduser("~/.npm-global/lib/node_modules")]
    # Also accept a local install in the project itself.
    roots.append(str(Path(__file__).resolve().parent.parent / "node_modules"))
    seen: set[str] = set()
    return [r for r in roots if r and not (r in seen or seen.add(r))]


def _find_plugin() -> str | None:
    for root in _global_node_modules():
        entry = Path(root) / "eslint-plugin-security" / "index.js"
        if entry.exists():
            return str(entry)
    return None


_TS_SUFFIXES = (".ts", ".tsx", ".mts", ".cts")


def _find_ts_parser() -> str | None:
    """The node_modules directory that holds @typescript-eslint/parser.

    Returned as the containing node_modules (not the package dir) because the
    parser only exposes its entry through package.json `exports`, which Node
    honours when requiring by package name but not by absolute directory."""
    for root in _global_node_modules():
        if (Path(root) / "@typescript-eslint" / "parser" / "package.json").exists():
            return root
        # The `typescript-eslint` meta-package bundles the parser.
        nested = Path(root) / "typescript-eslint" / "node_modules"
        if (nested / "@typescript-eslint" / "parser" / "package.json").exists():
            return str(nested)
    return None


def _make_config(plugin_path: str, ts_parser_root: str | None = None) -> str:
    """Generate an ESLint v9/v10 flat config that loads the security plugin by path.

    ESLint only lints *.js/*.mjs/*.cjs by default, so .jsx and TypeScript files
    need their own `files` entries (and TypeScript needs its parser) or they are
    silently skipped as "no matching configuration"."""
    ts_import = ""
    if ts_parser_root:
        anchor = json.dumps(str(Path(ts_parser_root) / "_webscan.js"))
        ts_import = (f"const tsParser = createRequire({anchor})"
                     f'("@typescript-eslint/parser");')
    ts_block = ("""
  {
    files: ["**/*.ts", "**/*.tsx", "**/*.mts", "**/*.cts"],
    languageOptions: {
      parser: tsParser,
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
  },""" if ts_parser_root else "")
    return f"""\
import {{ createRequire }} from "module";
const require = createRequire(import.meta.url);
const security = require("{plugin_path}");
{ts_import}

export default [
  security.configs.recommended,
  {{
    files: ["**/*.jsx"],
    languageOptions: {{ parserOptions: {{ ecmaFeatures: {{ jsx: true }} }} }},
  }},{ts_block}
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

    plugin_path = _find_plugin()
    if plugin_path is None:
        return [{"error": "eslint-plugin-security not installed (npm install -g eslint-plugin-security)"}]

    ts_parser_root = None
    if filepath.lower().endswith(_TS_SUFFIXES):
        ts_parser_root = _find_ts_parser()
        if ts_parser_root is None:
            return [{"error": "@typescript-eslint/parser not installed, needed for "
                              "TypeScript (npm install -g @typescript-eslint/parser)"}]

    abs_filepath = str(Path(filepath).resolve())
    file_dir = str(Path(filepath).resolve().parent)

    with tempfile.TemporaryDirectory() as tmpdir:
        cfg_path = Path(tmpdir) / "eslint.config.mjs"
        cfg_path.write_text(_make_config(plugin_path, ts_parser_root))

        env = os.environ.copy()
        if _NVM_BIN:
            env["PATH"] = _NVM_BIN + os.pathsep + env.get("PATH", "")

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
