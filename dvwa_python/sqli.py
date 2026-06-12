import sqlite3

def get_user(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # DVWA SQLi module equivalent
    query = "SELECT first_name, last_name FROM users WHERE user_id = '" + user_id + "'"
    cursor.execute(query)
    return cursor.fetchall()

def get_user_safe(user_id):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # Safe version using parameterized query
    cursor.execute("SELECT first_name, last_name FROM users WHERE user_id = ?", (user_id,))
    return cursor.fetchall()