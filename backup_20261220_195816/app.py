import os
import sqlite3
import secrets
import requests

from datetime import timedelta, datetime, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, jsonify,
    session, redirect, url_for, flash
)
from dotenv import load_dotenv
from authlib.integrations.flask_client import OAuth
from cryptography.fernet import Fernet

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET")

if not app.secret_key:
    raise RuntimeError("Заполни FLASK_SECRET в .env")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)

DB = "lordik.db"
MODEL = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")

try:
    cipher = Fernet(os.environ["ENCRYPTION_KEY"].encode())
except Exception:
    cipher = None

oauth = OAuth(app)

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()

if GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET:
    oauth.register(
        name="google",
        client_id=GOOGLE_CLIENT_ID,
        client_secret=GOOGLE_CLIENT_SECRET,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={
            "scope": "openid email profile"
        }
    )


def database():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = database()

    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            api_key BLOB
        )
    """)

    columns = [
        row["name"]
        for row in con.execute("PRAGMA table_info(users)").fetchall()
    ]

    if "google_sub" not in columns:
        con.execute("ALTER TABLE users ADD COLUMN google_sub TEXT")

    if "display_name" not in columns:
        con.execute("ALTER TABLE users ADD COLUMN display_name TEXT")

    con.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS users_google_sub_unique
        ON users(google_sub)
        WHERE google_sub IS NOT NULL
    """)

    con.commit()
    con.close()


init_db()


def csrf_valid():
    expected = session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    return bool(
        expected and supplied and
        secrets.compare_digest(expected, supplied)
    )


def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Войдите через Google"}), 401
        return func(*args, **kwargs)
    return wrapper


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return render_template(
        "index.html",
        logged_in=bool(session.get("user_id")),
        csrf=session["csrf_token"]
    )


@app.get("/login/google")
def google_login():
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return "Google OAuth ещё не настроен. Заполни GOOGLE_CLIENT_ID и GOOGLE_CLIENT_SECRET в .env", 503

    redirect_uri = url_for(
        "google_callback",
        _external=True
    )

    return oauth.google.authorize_redirect(redirect_uri)


@app.get("/auth/google/callback")
def google_callback():
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return "Google OAuth не настроен", 503

    try:
        token = oauth.google.authorize_access_token()

        response = requests.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={
                "Authorization": "Bearer " + token["access_token"]
            },
            timeout=20
        )

        response.raise_for_status()
        info = response.json()

        email = info.get("email", "").strip().lower()
        google_sub = info.get("sub", "")
        name = info.get("name", "Пользователь")

        if not email or not google_sub:
            return "Google не вернул необходимые данные аккаунта", 400

        if info.get("email_verified") is not True:
            return "Google email не подтверждён", 403

        con = database()

        user = con.execute(
            "SELECT id, google_sub FROM users WHERE google_sub=?",
            (google_sub,)
        ).fetchone()

        if user:
            user_id = user["id"]
            con.execute(
                "UPDATE users SET display_name=? WHERE id=?",
                (name, user_id)
            )
        else:
            existing = con.execute(
                "SELECT id, google_sub FROM users WHERE identity=?",
                (email,)
            ).fetchone()

            if existing:
                if existing["google_sub"] is not None:
                    con.close()
                    return "Этот email уже связан с другим Google ID", 409

                user_id = existing["id"]

                con.execute("""
                    UPDATE users
                    SET google_sub=?, display_name=?
                    WHERE id=?
                """, (google_sub, name, user_id))

            else:
                cursor = con.execute("""
                    INSERT INTO users
                    (identity, created_at, google_sub, display_name)
                    VALUES (?, ?, ?, ?)
                """, (
                    email,
                    datetime.now(timezone.utc).isoformat(),
                    google_sub,
                    name
                ))

                user_id = cursor.lastrowid

        con.commit()
        con.close()

        session.clear()
        session["user_id"] = user_id
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True

        return redirect(url_for("index"))

    except Exception:
        app.logger.exception("Google OAuth error")
        return "Не удалось выполнить вход через Google. Проверьте OAuth-настройки.", 400


@app.get("/api/account")
@login_required
def account():
    con = database()

    user = con.execute("""
        SELECT identity, display_name, created_at, api_key
        FROM users WHERE id=?
    """, (session["user_id"],)).fetchone()

    con.close()

    if not user:
        session.clear()
        return jsonify({"error": "Аккаунт не найден"}), 404

    return jsonify({
        "email": user["identity"],
        "name": user["display_name"],
        "created_at": user["created_at"],
        "has_api_key": user["api_key"] is not None
    })


@app.post("/api/save-key")
@login_required
def save_key():
    if not csrf_valid():
        return jsonify({"error": "Обновите страницу"}), 403

    if cipher is None:
        return jsonify({"error": "ENCRYPTION_KEY не настроен"}), 500

    data = request.get_json(silent=True) or {}
    key = str(data.get("api_key", "")).strip()

    if len(key) < 20 or len(key) > 500:
        return jsonify({"error": "Некорректная длина API-ключа"}), 400

    encrypted = cipher.encrypt(key.encode())

    con = database()
    con.execute(
        "UPDATE users SET api_key=? WHERE id=?",
        (encrypted, session["user_id"])
    )
    con.commit()
    con.close()

    return jsonify({"message": "API KEY успешно сохранён"})


@app.post("/api/chat")
@login_required
def chat():
    if not csrf_valid():
        return jsonify({"error": "Обновите страницу"}), 403

    data = request.get_json(silent=True) or {}
    message = str(data.get("message", "")).strip()

    if not message or len(message) > 12000:
        return jsonify({"error": "Пустое или слишком длинное сообщение"}), 400

    con = database()
    user = con.execute(
        "SELECT api_key FROM users WHERE id=?",
        (session["user_id"],)
    ).fetchone()
    con.close()

    if not user or not user["api_key"]:
        return jsonify({"error": "Сначала добавьте собственный API KEY"}), 400

    if cipher is None:
        return jsonify({"error": "Шифрование не настроено"}), 500

    try:
        key = cipher.decrypt(user["api_key"]).decode()

        response = requests.post(
            "https://api.openai.com/v1/responses",
            headers={
                "Authorization": f"Bearer {key}",
                "Content-Type": "application/json"
            },
            json={
                "model": MODEL,
                "input": message
            },
            timeout=90
        )

        if response.status_code >= 400:
            app.logger.error("OpenAI API status: %s", response.status_code)
            return jsonify({
                "error": "Ошибка OpenAI API. Проверьте ключ, модель и доступ к API."
            }), 502

        result = response.json()
        answer = ""

        for item in result.get("output", []):
            for part in item.get("content", []):
                if part.get("type") == "output_text":
                    answer += part.get("text", "")

        return jsonify({
            "answer": answer or "Модель не вернула текст."
        })

    except requests.Timeout:
        return jsonify({"error": "Время ожидания истекло"}), 504
    except Exception:
        app.logger.exception("Chat error")
        return jsonify({"error": "Ошибка чата"}), 500


@app.post("/api/logout")
@login_required
def logout():
    if not csrf_valid():
        return jsonify({"error": "Обновите страницу"}), 403

    session.clear()
    return jsonify({"redirect": "/"})


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
