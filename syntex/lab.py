from flask import Flask, request, make_response, render_template
from markupsafe import escape
import sqlite3

from .paths import asset_dir

app = Flask(
    __name__,
    template_folder=str(asset_dir("templates")),
    static_folder=str(asset_dir("static")),
)


# ==========================================
# TEST DATABASE
# ==========================================

def database():

    conn = sqlite3.connect(":memory:")

    conn.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT
        )
    """)

    conn.executemany(
        "INSERT INTO users VALUES (?, ?)",
        [
            (1, "demo_admin"),
            (2, "demo_student"),
            (3, "demo_guest")
        ]
    )

    return conn


# ==========================================
# LAB HOMEPAGE
# ==========================================

@app.get("/")
def home():
    response = make_response(render_template("lab.html"))
    response.set_cookie("demo", "fictional")
    return response


# ==========================================
# INTENTIONALLY VULNERABLE SQL ENDPOINT
# ==========================================

@app.get("/vulnerable/sql")
def vulnerable_sql():

    user_id = request.args.get("id", "1")

    conn = database()

    try:

        query = (
            "SELECT username FROM users "
            f"WHERE id = '{user_id}'"
        )

        rows = conn.execute(query).fetchall()

        return str(rows)

    except sqlite3.Error as e:

        return f"SQLite error: {escape(str(e))}", 500

    finally:

        conn.close()


# ==========================================
# SECURE SQL ENDPOINT
# ==========================================

@app.get("/secure/sql")
def secure_sql():

    user_id = request.args.get("id", "1")

    conn = database()

    try:

        rows = conn.execute(
            "SELECT username FROM users WHERE id = ?",
            (user_id,)
        ).fetchall()

        return str(rows)

    finally:

        conn.close()


# ==========================================
# INTENTIONALLY VULNERABLE XSS ENDPOINT
# ==========================================

@app.get("/vulnerable/xss")
def vulnerable_xss():

    value = request.args.get("q", "")

    return f"<h2>Search result: {value}</h2>"


# ==========================================
# SECURE XSS ENDPOINT
# ==========================================

@app.get("/secure/xss")
def secure_xss():

    value = request.args.get("q", "")

    return f"<h2>Search result: {escape(value)}</h2>"


# ==========================================
# START LOCAL TESTING LAB
# ==========================================

def main():
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )


if __name__ == "__main__":
    main()
