"""Test file: SSRF — Python"""
import requests
from urllib.parse import urlparse


# ── VULNERABLE ────────────────────────────────────────────────────────────────
def fetch_url_vulnerable(user_url: str) -> str:
    """VULNERABLE: fetches an arbitrary user-supplied URL — SSRF risk."""
    response = requests.get(user_url, timeout=5)
    return response.text


# ── SAFE ──────────────────────────────────────────────────────────────────────
_ALLOWED_HOSTS = {"example.com", "api.trusted.com"}


def fetch_url_safe(user_url: str) -> str:
    """SAFE: validates host against an allowlist before making the request."""
    parsed = urlparse(user_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http/https allowed")
    if parsed.hostname not in _ALLOWED_HOSTS:
        raise ValueError(f"Host not allowed: {parsed.hostname}")
    response = requests.get(user_url, timeout=5)
    return response.text
