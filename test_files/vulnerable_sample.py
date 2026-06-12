import sqlite3

def get_user_input():
    username = input("Enter username: ")
    return username

def search_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL Injection vulnerability here
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()

def display_comment(comment):
    # XSS vulnerability here
    html = "<div>" + comment + "</div>"
    return html

def process_login():
    username = get_user_input()
    result = search_user(username)
    return result