import os
import sqlite3
from datetime import timedelta
from pathlib import Path

from flask import Flask, redirect, render_template, session, url_for, request
from authlib.integrations.flask_client import OAuth
import config

BASE = Path(__file__).resolve().parent


app = Flask(__name__)
app.secret_key = config.FLASK_SECRET

if not app.secret_key or len(app.secret_key) < 32:
    raise RuntimeError("FLASK_SECRET отсутствует или слишком короткий. Проверь .env")

app.config.update(
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,  # Только для локального HTTP.
)

DB = BASE / "lordik.db"

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def migrate():
    con = db()
    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT,
            display_name TEXT,
            google_sub TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    columns = {
        row["name"]
        for row in con.execute("PRAGMA table_info(users)").fetchall()
    }

    # Добавляем недостающие столбцы, не удаляя существующие.
    for name, definition in [
        ("email", "TEXT"),
        ("display_name", "TEXT"),
        ("google_sub", "TEXT"),
        ("created_at", "TEXT"),
    ]:
        if name not in columns:
            con.execute(f"ALTER TABLE users ADD COLUMN {name} {definition}")

    con.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub
        ON users(google_sub)
        WHERE google_sub IS NOT NULL
    """)
    con.commit()
    con.close()

migrate()

oauth = OAuth(app)

client_id = config.GOOGLE_CLIENT_ID.strip()
client_secret = config.GOOGLE_CLIENT_SECRET.strip()

if client_id and client_secret:
    oauth.register(
        name="google",
        client_id=client_id,
        client_secret=client_secret,
        server_metadata_url=(
            "https://accounts.google.com/.well-known/openid-configuration"
        ),
        client_kwargs={"scope": "openid email profile"},
    )

@app.get("/")
def index():
    return render_template("index.html", user=session.get("user"))

@app.get("/login/google")
def login_google():
    if not client_id or not client_secret:
        return "Добавь GOOGLE_CLIENT_ID и GOOGLE_CLIENT_SECRET в .env", 503

    redirect_uri = url_for("google_callback", _external=True)
    return oauth.google.authorize_redirect(redirect_uri)

@app.get("/auth/google/callback")
def google_callback():
    token = oauth.google.authorize_access_token()
    info = token.get("userinfo")

    if not info:
        info = oauth.google.userinfo()

    if not info or not info.get("sub") or not info.get("email"):
        return "Google не вернул данные аккаунта.", 400

    if not info.get("email_verified"):
        return "Google не подтвердил адрес электронной почты.", 403

    google_sub = info["sub"]
    email = info["email"].lower()
    display_name = info.get("name") or email

    con = db()

    user = con.execute(
        "SELECT * FROM users WHERE google_sub = ?",
        (google_sub,)
    ).fetchone()

    if not user:
        user = con.execute(
            "SELECT * FROM users WHERE lower(email) = ?",
            (email,)
        ).fetchone()

    if user:
        con.execute("""
            UPDATE users
            SET google_sub = ?, email = ?, display_name = ?
            WHERE id = ?
        """, (google_sub, email, display_name, user["id"]))
        user_id = user["id"]
    else:
        cur = con.execute("""
            INSERT INTO users (google_sub, email, display_name)
            VALUES (?, ?, ?)
        """, (google_sub, email, display_name))
        user_id = cur.lastrowid

    con.commit()
    con.close()

    session.clear()
    session.permanent = True
    session["user"] = {
        "id": user_id,
        "email": email,
        "name": display_name,
    }

    return redirect(url_for("index"))

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.get("/api/account")
def account():
    user = session.get("user")
    if not user:
        return {"authenticated": False}, 401

    return {"authenticated": True, "user": user}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

