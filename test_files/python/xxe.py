"""Test file: XML External Entity Injection (XXE) — Python
CVE pattern: xml.etree.ElementTree / lxml without DTD disabled
CVE-2024-22024 (Ivanti XXE), CVE-2025-49493 (Akamai CloudTest XXE)
Payload: <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>
Bandit does not flag ElementTree XXE — only flags minidom/pulldom.
"""
import xml.etree.ElementTree as ET
from defusedxml import ElementTree as SafeET
from io import StringIO


# ── VULNERABLE ────────────────────────────────────────────────────────────────
def parse_xml_vulnerable(xml_string: str) -> dict:
    """VULNERABLE: standard ElementTree processes external entity references.
    On CPython ≤ 3.7 and lxml, an attacker can read local files or trigger
    SSRF via a SYSTEM entity pointing to file:// or http:// URIs.
    """
    root = ET.fromstring(xml_string)
    return {child.tag: child.text for child in root}


# ── VULNERABLE (lxml without resolve_entities=False) ─────────────────────────
def parse_xml_lxml_vulnerable(xml_string: str):
    """VULNERABLE: lxml's default parser resolves external entities and
    supports network DTDs — attacker can exfiltrate /etc/passwd."""
    try:
        from lxml import etree
        return etree.fromstring(xml_string.encode())
    except ImportError:
        return None


# ── SAFE ──────────────────────────────────────────────────────────────────────
def parse_xml_safe(xml_string: str) -> dict:
    """SAFE: defusedxml raises on any DTD or external entity — no data leakage."""
    root = SafeET.fromstring(xml_string)
    return {child.tag: child.text for child in root}
