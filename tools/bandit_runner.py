import json
import subprocess
from pathlib import Path

_BANDIT_ID_MAP = {
    "B101": "Assert Used",
    "B102": "Exec Used",
    "B103": "Setting Permissions",
    "B104": "Hardcoded Bind All Interfaces",
    "B105": "Hardcoded Password String",
    "B106": "Hardcoded Password Function Arg",
    "B107": "Hardcoded Password Default",
    "B108": "Probable Insecure Usage of Temp File",
    "B110": "Try Except Pass",
    "B112": "Try Except Continue",
    "B201": "Flask Debug True",
    "B202": "Tarfile Unsafe Members",
    "B301": "Pickle Usage",
    "B302": "Marshal Usage",
    "B303": "MD5 or SHA1 Usage",
    "B304": "Ciphers RC4 DES",
    "B305": "Cipher ECB Mode",
    "B306": "mktemp Usage",
    "B307": "Eval Usage",
    "B308": "Mark Safe Usage",
    "B310": "urllib_urlopen",
    "B311": "Random Usage",
    "B312": "Telnetlib Usage",
    "B313": "XML Bad cElementTree",
    "B314": "XML Bad ElementTree",
    "B315": "XML Bad Expat",
    "B316": "XML Bad Minidom",
    "B317": "XML Bad Pulldom",
    "B318": "XML Bad Sax",
    "B319": "XML Bad Xmlrpc",
    "B320": "XML Bad Xmlsec",
    "B321": "FTP Usage",
    "B322": "Input Usage",
    "B323": "Unverified Context",
    "B324": "Hashlib",
    "B325": "MkTemp",
    "B401": "Import Telnetlib",
    "B402": "Import FTPLib",
    "B403": "Import Pickle",
    "B404": "Import Subprocess",
    "B405": "Import XML ETree",
    "B406": "Import XML SAX",
    "B407": "Import XML Expat",
    "B408": "Import XML MiniDOM",
    "B409": "Import XML PullDOM",
    "B410": "Import LXML",
    "B411": "Import XMLRPC",
    "B412": "Import HTTPoxy",
    "B413": "Import Pycrypto",
    "B501": "Request With No Cert Validation",
    "B502": "SSL with Bad Version",
    "B503": "SSL with Bad Defaults",
    "B504": "SSL with No Version",
    "B505": "Weak Cryptographic Key",
    "B506": "YAML Load",
    "B507": "SSH No Host Key Verification",
    "B601": "Paramiko Calls",
    "B602": "Subprocess Popen With Shell Equals True",
    "B603": "Subprocess Without Shell Equals True",
    "B604": "Any Other Function With Shell Equals True",
    "B605": "Start Process With A Shell",
    "B606": "Start Process With No Shell",
    "B607": "Start Process With Partial Path",
    "B608": "Hardcoded SQL Expressions",
    "B609": "Linux Commands Wildcard Injection",
    "B610": "Django Extra Used",
    "B611": "Django RawSQL Used",
    "B701": "Jinja2 Autoescape False",
    "B702": "Use Of Mako Templates",
    "B703": "Django Mark Safe",
}


def run(filepath: str) -> list[dict]:
    """Run Bandit on filepath and return a list of findings."""
    if not Path(filepath).exists():
        return [{"error": f"File not found: {filepath}"}]

    try:
        proc = subprocess.run(
            ["bandit", "-r", filepath, "-f", "json", "--quiet"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        data = json.loads(raw)
    except FileNotFoundError:
        return [{"error": "bandit not installed"}]
    except json.JSONDecodeError as exc:
        return [{"error": f"JSON parse error: {exc}"}]

    findings = []
    for item in data.get("results", []):
        test_id = item.get("test_id", "")
        findings.append(
            {
                "test_id": test_id,
                "test_name": _BANDIT_ID_MAP.get(test_id, item.get("test_name", test_id)),
                "severity": item.get("issue_severity", "UNKNOWN"),
                "line_number": item.get("line_number"),
                "code": item.get("code", ""),
                "filename": item.get("filename", filepath),
            }
        )
    return findings
