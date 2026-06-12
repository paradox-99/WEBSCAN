"""Test file: Command Injection — Python"""
import subprocess
import shlex


# ── VULNERABLE ────────────────────────────────────────────────────────────────
def ping_host_vulnerable(host: str) -> str:
    """VULNERABLE: shell=True with user-controlled host allows command injection."""
    result = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


# ── SAFE ──────────────────────────────────────────────────────────────────────
def ping_host_safe(host: str) -> str:
    """SAFE: passes arguments as a list; no shell interpolation possible."""
    # basic hostname validation
    if not host.replace(".", "").replace("-", "").isalnum():
        raise ValueError("Invalid hostname")
    result = subprocess.run(
        ["ping", "-c", "1", host],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.stdout
