import sqlite3
import subprocess
import requests

SECRET_KEY = "hardcoded_secret_123"
DB_PASSWORD = "admin1234"

def login(username, password):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL Injection vulnerability
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor.execute(query)
    return cursor.fetchone()

def render_profile(user_data):
    # XSS vulnerability
    name = user_data.get("name", "")
    return f"<h1>Welcome {name}</h1>"

def ping_host(hostname):
    # Command Injection vulnerability
    result = subprocess.run(f"ping -c 1 {hostname}", shell=True, capture_output=True)
    return result.stdout

def fetch_url(user_url):
    # SSRF vulnerability
    response = requests.get(user_url)
    return response.text

def hash_password(password):
    import hashlib
    # Weak hashing - MD5
    return hashlib.md5(password.encode()).hexdigest()

def safe_function(a, b):
    # This is safe - no vulnerability
    return a + b