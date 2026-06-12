"""Test file: Insecure Deserialization — Python
CVE pattern: pickle.loads / yaml.load on untrusted data → arbitrary code execution
CVE-2025-61622 (PyFory), CVE-2025-23254 (pickle gadget chains)
Not detectable by Bandit in context: Bandit flags yaml.load but misses pickle
wrapped inside base64 decode chains.
"""
import pickle
import base64
import yaml
import json


# ── VULNERABLE (pickle) ───────────────────────────────────────────────────────
def load_user_session_vulnerable(serialized_data: bytes):
    """VULNERABLE: deserializes untrusted bytes with pickle.
    Attacker crafts a payload: pickle.dumps(os.system('id')) and sends it.
    Any callable in the __reduce__ method executes on deserialization.
    """
    return pickle.loads(serialized_data)


# ── VULNERABLE (yaml) ─────────────────────────────────────────────────────────
def parse_config_vulnerable(yaml_string: str):
    """VULNERABLE: yaml.load without Loader=SafeLoader allows
    !!python/object/apply:os.system ['rm -rf /'] in the YAML payload."""
    return yaml.load(yaml_string)


# ── SAFE (pickle replaced with JSON) ─────────────────────────────────────────
def load_user_session_safe(serialized_data: str):
    """SAFE: JSON is a data-only format — no code execution possible."""
    return json.loads(serialized_data)


# ── SAFE (yaml with SafeLoader) ───────────────────────────────────────────────
def parse_config_safe(yaml_string: str):
    """SAFE: SafeLoader disables Python object tags — only plain data allowed."""
    return yaml.load(yaml_string, Loader=yaml.SafeLoader)
