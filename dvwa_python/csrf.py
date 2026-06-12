from flask import request, session
import sqlite3

def change_password():
    # DVWA CSRF module equivalent — no token validation
    new_password = request.form.get("password_new", "")
    confirm      = request.form.get("password_conf", "")

    if new_password == confirm:
        user_id = session.get("user_id")
        conn    = sqlite3.connect("users.db")
        cursor  = conn.cursor()
        cursor.execute(
            "UPDATE users SET password=? WHERE user_id=?",
            (new_password, user_id)
        )
        conn.commit()
        return "Password changed"
    return "Passwords do not match"

def change_password_safe():
    # Safe version — validates CSRF token
    token          = request.form.get("csrf_token", "")
    session_token  = session.get("csrf_token", "")

    if token != session_token or not token:
        return "Invalid CSRF token"

    new_password = request.form.get("password_new", "")
    confirm      = request.form.get("password_conf", "")

    if new_password == confirm:
        user_id = session.get("user_id")
        conn    = sqlite3.connect("users.db")
        cursor  = conn.cursor()
        cursor.execute(
            "UPDATE users SET password=? WHERE user_id=?",
            (new_password, user_id)
        )
        conn.commit()
        return "Password changed"
    return "Passwords do not match"