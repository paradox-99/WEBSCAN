"""Test file: SQL Injection — Python"""
import sqlite3


# ── VULNERABLE ────────────────────────────────────────────────────────────────
def get_user_vulnerable(username: str):
    """VULNERABLE: string concatenation directly into SQL query."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()


# ── SAFE ──────────────────────────────────────────────────────────────────────
def get_user_safe(username: str):
    """SAFE: parameterised query prevents SQL injection."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchall()
