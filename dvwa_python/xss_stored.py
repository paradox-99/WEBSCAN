import sqlite3
from flask import request

def store_comment():
    # DVWA XSS Stored module equivalent
    comment = request.form.get("comment", "")
    conn = sqlite3.connect("guestbook.db")
    cursor = conn.cursor()
    cursor.execute("INSERT INTO comments (comment) VALUES (?)", (comment,))
    conn.commit()
    return comment

def display_comments():
    conn = sqlite3.connect("guestbook.db")
    cursor = conn.cursor()
    cursor.execute("SELECT comment FROM comments")
    rows = cursor.fetchall()
    # XSS - directly rendering stored content
    output = ""
    for row in rows:
        output += "<div>" + row[0] + "</div>"
    return output