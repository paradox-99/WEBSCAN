"""Hard-coded secrets: API keys, tokens, private keys, passwords in URLs.

The model already flags secrets it sees in the code it reads, but it reads
functions and top-level code of four languages, not `.env` files, YAML and
JSON config, shell scripts or Terraform, which is where most leaked
credentials live. This scanner reads all of them, with two kinds of rule:

  * provider rules: token formats that identify themselves (AWS `AKIA...`,
    GitHub `ghp_...`, Stripe `sk_live_...`, private key headers). A match is
    almost certainly a real credential: reported as *Confirmed*;
  * a generic rule: a long, random-looking string under a secret-like name
    (`apiKey = "..."`, `DB_PASSWORD=...`). Reported as *Needs review*.

Placeholders (`your-api-key`, `xxxx`, `${TOKEN}`, `changeme`) are skipped. A
`.env` file that git ignores is where secrets belong, so it is not scanned;
one that is committed, or uploaded, is.

The secret itself never leaves this module: findings carry a redacted form
(`AKIA…(20 chars)`), and the scanner masks it in every code snippet it shows.
"""
import math
import re
import subprocess
from pathlib import Path

from core.chunk_select import secret_name
from core.paths import is_test_path, leads_outside

# (rule id, label, severity, pattern with the secret as group 1)
_PROVIDER_RULES: list[tuple[str, str, str, re.Pattern]] = [(r, l, s, re.compile(p)) for r, l, s, p in [
    ("aws-access-key-id", "AWS access key ID", "High",
     r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
    ("aws-secret-access-key", "AWS secret access key", "High",
     r"(?i)aws.{0,20}?(?:secret|private).{0,20}?[=:]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
    ("github-token", "GitHub token", "High", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b"),
    ("github-fine-grained-token", "GitHub token", "High", r"\b(github_pat_[A-Za-z0-9_]{82})\b"),
    ("gitlab-token", "GitLab token", "High", r"\b(glpat-[A-Za-z0-9_-]{20})\b"),
    ("slack-token", "Slack token", "High", r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ("slack-webhook", "Slack webhook URL", "Medium",
     r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)"),
    ("stripe-live-key", "Stripe live secret key", "High", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
    ("stripe-test-key", "Stripe test secret key", "Low", r"\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b"),
    ("google-api-key", "Google API key", "Medium", r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
    ("google-oauth-secret", "Google OAuth client secret", "High", r"\b(GOCSPX-[A-Za-z0-9_-]{28})\b"),
    ("openai-api-key", "OpenAI API key", "High",
     r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})"),
    ("openai-project-key", "OpenAI API key", "High", r"\b(sk-proj-[A-Za-z0-9_-]{40,})"),
    ("anthropic-api-key", "Anthropic API key", "High", r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})"),
    ("groq-api-key", "Groq API key", "High", r"\b(gsk_[A-Za-z0-9]{52})\b"),
    ("huggingface-token", "Hugging Face token", "High", r"\b(hf_[A-Za-z]{34})\b"),
    ("sendgrid-api-key", "SendGrid API key", "High", r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
    ("twilio-api-key", "Twilio API key", "Medium", r"\b(SK[0-9a-f]{32})\b"),
    ("mailgun-api-key", "Mailgun API key", "Medium", r"\b(key-[0-9a-zA-Z]{32})\b"),
    ("npm-token", "npm access token", "High", r"\b(npm_[A-Za-z0-9]{36})\b"),
    ("pypi-token", "PyPI API token", "High", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"),
    ("shopify-token", "Shopify access token", "High", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
    ("digitalocean-token", "DigitalOcean token", "High", r"\b(dop_v1_[a-f0-9]{64})\b"),
    ("telegram-bot-token", "Telegram bot token", "High", r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b"),
    ("azure-storage-key", "Azure storage account key", "High",
     r"AccountKey=([A-Za-z0-9+/]{86}==)"),
    ("private-key", "Private key", "High",
     r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"),
    ("jwt", "Hard-coded JSON Web Token", "Medium",
     r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
    ("url-password", "Password in a connection URL", "High",
     r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver"
     r"|ftp|smtp|https?)://[^\s:/@'\"]+:([^\s@'\"/]{3,})@[^\s'\"]+)"),
]]

# `name = "value"`, `name: 'value'`, `"name": "value"`, `name => 'value'`
_ASSIGNMENT = re.compile(
    r"""(?P<name>[A-Za-z_][\w.-]*)['"]?\s*(?:=|:|=>|:=|\?\?=)\s*(?P<q>['"`])(?P<value>[^'"`\s]{8,})(?P=q)""")
# KEY=value in .env-style files (quotes optional).
_ENV_LINE = re.compile(
    r"""^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(?P<q>['"]?)(?P<value>[^'"\s#]{6,})(?P=q)\s*(?:#.*)?$""")

_PLACEHOLDER = re.compile(
    r"example|sample|dummy|placeholder|changeme|change[_-]?me|your[_-]|<[^>]*>|\$\{|\{\{|%\(|"
    r"xxxx|\*\*\*|\.\.\.|redacted|insert|replace|todo|fake|^(?:test|secret|password|none|null)$",
    re.IGNORECASE)
# References to where a secret is kept, not the secret.
_REFERENCE = re.compile(r"process\.env|os\.environ|getenv|ENV\[|\$_ENV|config\(|settings\.", re.I)

# Files worth reading for secrets besides source code.
_CONFIG_SUFFIXES = {".env", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf",
                    ".properties", ".xml", ".sh", ".bash", ".zsh", ".ps1", ".tf", ".tfvars",
                    ".pem", ".key", ".sql", ".go", ".java", ".rb", ".cs", ".kt", ".rs",
                    ".swift", ".scala", ".html"}
_CONFIG_NAMES = {".env", ".npmrc", ".pypirc", ".netrc", ".htpasswd", ".git-credentials",
                 "dockerfile", "credentials", "docker-compose.yml", "docker-compose.yaml"}
# Machine-written files full of hashes that look like keys.
_SKIP_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
               "composer.lock", "poetry.lock", "pipfile.lock", "uv.lock", "cargo.lock",
               "go.sum", "gemfile.lock"}
_MAX_BYTES = 1_000_000


def is_candidate(path: Path) -> bool:
    """A file this scanner reads (source files are passed in separately)."""
    name = path.name.lower()
    if name in _SKIP_NAMES or name.endswith((".min.js", ".map", ".lock")):
        return False
    return (name in _CONFIG_NAMES or name.startswith(".env")
            or path.suffix.lower() in _CONFIG_SUFFIXES)


def _is_env_file(path: Path) -> bool:
    return path.name.lower().startswith(".env") or path.suffix.lower() == ".env"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def redact(secret: str) -> str:
    """`AKIAIOSFODNN7EXAMPLE` -> `AKIA…(20 chars)`; private key headers stay."""
    if secret.startswith("-----BEGIN"):
        return secret
    keep = 4 if len(secret) > 12 else 2
    return f"{secret[:keep]}…({len(secret)} chars)"


def _url_secret(m: re.Match) -> str | None:
    password = m.group(2)
    if _PLACEHOLDER.search(password) or password.lower() in ("password", "pass", "pwd"):
        return None
    return password


_LOCAL_HOST = re.compile(r"@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|db|postgres|mysql|"
                         r"redis|mongo|host\.docker\.internal)(?=[:/]|$)", re.I)
# A value like a test fixture: `test-secret-123`, `dev_key`.
_TEST_VALUE = re.compile(r"^(?:test|dev|local|demo|mock|ci)[_-]|[_-](?:test|dev|local)$", re.I)

_STRONG_WORDS = {"secret", "secrets", "password", "passwords", "passwd", "pwd", "passphrase",
                 "token", "tokens", "apikey", "credential", "credentials", "creds",
                 "privatekey", "accesskey", "secretkey"}
_KEY_QUALIFIERS = {"api", "private", "access", "secret", "signing", "encryption", "master",
                   "auth", "client", "license", "hmac", "jwt", "service"}


def _name_words(name: str) -> set[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name or "")
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return {w for w in re.split(r"[^A-Za-z0-9]+", name.lower()) if w}


def _secret_holder(name: str) -> bool:
    """Stricter than chunk_select.secret_name: `key` alone is a storage or
    React key far more often than a credential, so it needs a qualifier."""
    if not secret_name(name):
        return False
    words = _name_words(name)
    return bool(words & _STRONG_WORDS) or ("key" in words and bool(words & _KEY_QUALIFIERS))


def _generic_ok(name: str, value: str) -> bool:
    if not _secret_holder(name) or _PLACEHOLDER.search(value) or _REFERENCE.search(value):
        return False
    if _TEST_VALUE.search(value):
        return False
    if re.fullmatch(r"[a-z][a-z0-9]*(?:[._:/-][a-z0-9]+)*", value):
        return False                         # words joined up: `auth_token_v1`, `x-api-key`
    if re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I) and "@" not in value:
        return False                         # a URL without credentials
    if value.startswith(("/", "./", "../")):
        return False                         # a path
    return entropy(value) >= 3.0 and len(set(value)) >= 6


def _is_example_file(path: Path) -> bool:
    low = path.name.lower()
    return any(t in low for t in (".example", ".sample", ".template", ".dist", "example."))


def scan_text(text: str, path: Path) -> list[dict]:
    """Findings in one file's text: {line, rule, label, severity, confidence,
    secret (raw: for masking only), redacted, message}."""
    out: list[dict] = []
    env_file = _is_env_file(path)
    example = _is_example_file(path)
    for no, line in enumerate(text.splitlines(), start=1):
        if len(line) > 4000:
            continue                         # minified or data: not hand-written config
        taken: list[tuple[int, int]] = []
        for rule, label, severity, rx in _PROVIDER_RULES:
            for m in rx.finditer(line):
                secret = m.group(1)
                if rule == "url-password":
                    pw = _url_secret(m)
                    if pw is None:
                        continue
                    secret = pw
                elif _PLACEHOLDER.search(secret) and rule != "private-key":
                    continue
                if any(a <= m.start(1) < b for a, b in taken):
                    continue
                taken.append((m.start(1), m.end(1)))
                sev, conf = severity, "confirmed"
                if rule == "url-password" and (_LOCAL_HOST.search(m.group(1)) or example):
                    # A local development database: worth knowing, rarely a leak.
                    sev, conf = "Low", "uncertain"
                elif rule == "stripe-test-key":
                    conf = "uncertain"
                out.append({"line": no, "rule": rule, "label": label, "severity": sev,
                            "confidence": conf, "secret": secret,
                            "redacted": redact(secret)})
        if taken or example or len(line) > 400:
            continue                         # example files and minified lines: provider formats only
        rx = _ENV_LINE if env_file else _ASSIGNMENT
        for m in rx.finditer(line):
            name, value = m.group("name"), m.group("value")
            if not _generic_ok(name.rsplit(".", 1)[-1], value):
                continue
            out.append({"line": no, "rule": "generic-secret",
                        "label": f"Hard-coded secret in {name}",
                        "severity": "High" if env_file else "Medium",
                        "confidence": "uncertain", "secret": value, "redacted": redact(value)})
            break
    for f in out:
        where = "a .env file" if env_file else "the code"
        f["message"] = (f"{f['label']} ({f['redacted']}) is written into {where}. Anyone who "
                        f"can read the repository or the deployed files can use it. Move it to "
                        f"a secret store or an environment variable that is not committed, and "
                        f"revoke and rotate this one.")
    return out


def _git_ignored(paths: list[Path]) -> set[str]:
    """Which of these files git ignores (none, outside a repository)."""
    if not paths:
        return set()
    by_dir: dict[Path, list[Path]] = {}
    for p in paths:
        by_dir.setdefault(p.parent, []).append(p)
    ignored: set[str] = set()
    for d, ps in by_dir.items():
        try:
            proc = subprocess.run(["git", "check-ignore", "--", *[str(p) for p in ps]],
                                  cwd=d, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            continue
        ignored.update(str(Path(d, x.strip()).resolve()) if not Path(x.strip()).is_absolute()
                       else str(Path(x.strip()).resolve())
                       for x in proc.stdout.splitlines() if x.strip())
    return ignored


def collect(paths: list[str], skip_dirs: set[str], include_tests: bool) -> list[Path]:
    """Config-type files under `paths` (source files come from the scanner)."""
    out: list[Path] = []
    for raw in paths:
        root = Path(raw).resolve()
        if root.is_file():
            if is_candidate(root):
                out.append(root)
            continue
        for p in root.rglob("*"):
            try:
                if not p.is_file() or not is_candidate(p):
                    continue
                rel = p.relative_to(root)
                if any(part in skip_dirs for part in rel.parts) or leads_outside(p, root):
                    continue
                if not include_tests and is_test_path(rel):
                    continue
                if p.stat().st_size > _MAX_BYTES:
                    continue
            except OSError:
                continue
            out.append(p)
    return out


def scan_files(files: list[Path], roots: list[str] | None = None) -> dict[str, list[dict]]:
    """{absolute path: findings} for the given files. `.env` files git ignores
    are skipped: that is where secrets are supposed to be.

    That holds only when the scanned folder (`roots`) is not ignored itself:
    an upload unpacked under an ignored folder, or a copy of a project inside
    another repository's ignored directory, would otherwise have every `.env`
    look deliberately ignored."""
    env_files = [f for f in files if _is_env_file(f)]
    ignored = _git_ignored(env_files)
    if ignored and roots:
        root_paths = [Path(r).resolve() for r in roots]
        untrusted = _git_ignored([r for r in root_paths if r.exists()])
        ignored = {f for f in ignored
                   if not any(Path(f).is_relative_to(u) for u in map(Path, untrusted))}
    out: dict[str, list[dict]] = {}
    for f in files:
        key = str(f.resolve())
        if key in ignored:
            continue
        try:
            raw = f.read_bytes()[:_MAX_BYTES]
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue                         # binary
        found = scan_text(raw.decode("utf-8", "replace"), f)
        if found:
            out[key] = found
    return out
