import subprocess
from flask import request

def ping_host():
    # DVWA Command Injection module equivalent
    target = request.form.get("ip", "")
    result = subprocess.run(
        f"ping -c 4 {target}",
        shell=True,
        capture_output=True,
        text=True
    )
    return result.stdout

def ping_host_safe():
    import re
    target = request.form.get("ip", "")
    # validate IP format before using
    if not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target):
        return "Invalid IP address"
    result = subprocess.run(
        ["ping", "-c", "4", target],
        capture_output=True,
        text=True
    )
    return result.stdout