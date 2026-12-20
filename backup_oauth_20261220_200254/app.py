import os
import sqlite3
import secrets
import requests
from pathlib import Path
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from dotenv import load_dotenv
from authlib.integrations.flask_client import OAuth
from cryptography.fernet import Fernet

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET", "")

if len(app.secret_key) < 32:
    raise RuntimeError("Укажи длинный FLASK_SECRET в .env")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024

DB = "lordik.db"
MODEL = os.getenv("OPENAI_MODEL", "gpt-4.1-mini")
GEMINI_MODEL = os.getenv("GEMINI_IMAGE_MODEL", "")
UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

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
        client_kwargs={"scope": "openid email profile"}
    )

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def now():
    return datetime.now(timezone.utc).isoformat()

def init_db():
    con = db()

    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL,
            api_key BLOB
        )
    """)

    columns = {r["name"] for r in con.execute("PRAGMA table_info(users)")}

    migrations = {
        "google_sub": "TEXT",
        "display_name": "TEXT",
        "plan": "TEXT DEFAULT 'free'",
        "theme": "TEXT DEFAULT 'dark'"
    }

    for name, definition in migrations.items():
        if name not in columns:
            con.execute(f"ALTER TABLE users ADD COLUMN {name} {definition}")

    con.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS users_google_sub_unique
        ON users(google_sub)
        WHERE google_sub IS NOT NULL
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS chats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS uploads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            size INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    con.commit()
    con.close()

init_db()

def csrf_valid():
    expected = session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    return bool(expected and supplied and secrets.compare_digest(expected, supplied))

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify(error="Войдите через Google"), 401
        return fn(*args, **kwargs)
    return wrapper

def get_user():
    con = db()
    user = con.execute(
        "SELECT * FROM users WHERE id=?",
        (session["user_id"],)
    ).fetchone()
    con.close()
    return user

def is_plus(user):
    return bool(user and user["plan"] == "plus")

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
        return "Настрой Google OAuth в .env", 503

    return oauth.google.authorize_redirect(
        url_for("google_callback", _external=True)
    )

@app.get("/auth/google/callback")
def google_callback():
    try:
        token = oauth.google.authorize_access_token()
        info = oauth.google.userinfo()

        email = (info.get("email") or "").strip().lower()
        sub = info.get("sub")
        name = info.get("name") or "Пользователь"

        if not email or not sub or info.get("email_verified") is not True:
            return "Google не подтвердил аккаунт", 403

        con = db()
        user = con.execute(
            "SELECT id FROM users WHERE google_sub=?",
            (sub,)
        ).fetchone()

        if user:
            uid = user["id"]
            con.execute(
                "UPDATE users SET display_name=? WHERE id=?",
                (name, uid)
            )
        else:
            old = con.execute(
                "SELECT id,google_sub FROM users WHERE identity=?",
                (email,)
            ).fetchone()

            if old:
                if old["google_sub"] is not None:
                    con.close()
                    return "Email уже связан с другим Google ID", 409

                uid = old["id"]
                con.execute(
                    "UPDATE users SET google_sub=?,display_name=? WHERE id=?",
                    (sub, name, uid)
                )
            else:
                cur = con.execute("""
                    INSERT INTO users(identity,created_at,google_sub,display_name)
                    VALUES(?,?,?,?)
                """, (email, now(), sub, name))
                uid = cur.lastrowid

        con.commit()
        con.close()

        session.clear()
        session["user_id"] = uid
        session["csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True

        return redirect(url_for("index"))

    except Exception:
        app.logger.exception("Google login error")
        return "Ошибка Google OAuth. Проверь настройки.", 400

@app.get("/api/account")
@login_required
def account():
    user = get_user()

    if not user:
        session.clear()
        return jsonify(error="Аккаунт не найден"), 404

    plus = is_plus(user)

    return jsonify({
        "name": user["display_name"],
        "email": user["identity"],
        "created_at": user["created_at"],
        "has_api_key": user["api_key"] is not None,
        "plan": "plus" if plus else "free",
        "message_limit": 200 if plus else 30,
        "upload_limit_mb": 50 if plus else 10,
        "theme": user["theme"] or "dark"
    })

@app.post("/api/profile")
@login_required
def profile():
    if not csrf_valid():
        return jsonify(error="Обнови страницу"), 403

    theme = (request.get_json(silent=True) or {}).get("theme", "dark")

    if theme not in ("dark", "light", "midnight"):
        return jsonify(error="Неизвестная тема"), 400

    con = db()
    con.execute(
        "UPDATE users SET theme=? WHERE id=?",
        (theme, session["user_id"])
    )
    con.commit()
    con.close()

    return jsonify(ok=True)

@app.post("/api/save-key")
@login_required
def save_key():
    if not csrf_valid():
        return jsonify(error="Обнови страницу"), 403

    if cipher is None:
        return jsonify(error="ENCRYPTION_KEY не настроен"), 500

    key = str((request.get_json(silent=True) or {}).get("api_key", "")).strip()

    if len(key) < 20 or len(key) > 500:
        return jsonify(error="Некорректный API-ключ"), 400

    con = db()
    con.execute(
        "UPDATE users SET api_key=? WHERE id=?",
        (cipher.encrypt(key.encode()), session["user_id"])
    )
    con.commit()
    con.close()

    return jsonify(message="API-ключ сохранён")

@app.get("/api/chats")
@login_required
def chats():
    con = db()
    rows = con.execute("""
        SELECT id,title,created_at,updated_at
        FROM chats WHERE user_id=?
        ORDER BY updated_at DESC LIMIT 100
    """, (session["user_id"],)).fetchall()
    con.close()

    return jsonify(chats=[dict(x) for x in rows])

@app.get("/api/chats/<int:chat_id>")
@login_required
def chat_detail(chat_id):
    con = db()

    owner = con.execute(
        "SELECT id FROM chats WHERE id=? AND user_id=?",
        (chat_id, session["user_id"])
    ).fetchone()

    if not owner:
        con.close()
        return jsonify(error="Чат не найден"), 404

    rows = con.execute("""
        SELECT role,content,created_at FROM messages
        WHERE chat_id=? ORDER BY id
    """, (chat_id,)).fetchall()

    con.close()
    return jsonify(messages=[dict(x) for x in rows])

@app.post("/api/chat")
@login_required
def chat():
    if not csrf_valid():
        return jsonify(error="Обнови страницу"), 403

    message = str((request.get_json(silent=True) or {}).get("message", "")).strip()

    if not message or len(message) > 12000:
        return jsonify(error="Пустое или слишком длинное сообщение"), 400

    user = get_user()

    if not user or not user["api_key"]:
        return jsonify(error="Добавь OpenAI API-ключ"), 400

    if cipher is None:
        return jsonify(error="Шифрование не настроено"), 500

    data = request.get_json(silent=True) or {}
    chat_id = data.get("chat_id")

    con = db()

    if chat_id:
        owned = con.execute(
            "SELECT id FROM chats WHERE id=? AND user_id=?",
            (chat_id, session["user_id"])
        ).fetchone()

        if not owned:
            con.close()
            return jsonify(error="Чат не найден"), 404
    else:
        cur = con.execute("""
            INSERT INTO chats(user_id,title,created_at,updated_at)
            VALUES(?,?,?,?)
        """, (session["user_id"], message[:55], now(), now()))
        chat_id = cur.lastrowid

    con.execute(
        "INSERT INTO messages(chat_id,role,content,created_at) VALUES(?,?,?,?)",
        (chat_id, "user", message, now())
    )

    history = con.execute("""
        SELECT role,content FROM messages
        WHERE chat_id=? ORDER BY id DESC LIMIT 20
    """, (chat_id,)).fetchall()

    history = list(reversed(history))

    con.execute(
        "UPDATE chats SET updated_at=? WHERE id=?",
        (now(), chat_id)
    )
    con.commit()
    con.close()

    try:
        key = cipher.decrypt(user["api_key"]).decode()

        inputs = [
            {"role": x["role"], "content": [
                {"type": "input_text", "text": x["content"]}
            ]}
            for x in history
        ]

        response = requests.post(
            "https://api.openai.com/v1/responses",
            headers={
                "Authorization": "Bearer " + key,
                "Content-Type": "application/json"
            },
            json={"model": MODEL, "input": inputs},
            timeout=90
        )

        if response.status_code >= 400:
            app.logger.error("OpenAI API: %s", response.text[:300])
            return jsonify(error="Ошибка OpenAI API. Проверь ключ и модель."), 502

        result = response.json()
        answer = ""

        for item in result.get("output", []):
            for part in item.get("content", []):
                if part.get("type") == "output_text":
                    answer += part.get("text", "")

        answer = answer or "Модель не вернула текст."

        con = db()
        con.execute(
            "INSERT INTO messages(chat_id,role,content,created_at) VALUES(?,?,?,?)",
            (chat_id, "assistant", answer, now())
        )
        con.execute(
            "UPDATE chats SET updated_at=? WHERE id=?",
            (now(), chat_id)
        )
        con.commit()
        con.close()

        return jsonify(answer=answer, chat_id=chat_id)

    except requests.Timeout:
        return jsonify(error="Истекло время ожидания"), 504
    except Exception:
        app.logger.exception("Chat error")
        return jsonify(error="Ошибка чата"), 500

@app.post("/api/upload")
@login_required
def upload():
    if not csrf_valid():
        return jsonify(error="Обнови страницу"), 403

    f = request.files.get("file")

    if not f or not f.filename:
        return jsonify(error="Выбери файл"), 400

    user = get_user()
    limit = (50 if is_plus(user) else 10) * 1024 * 1024
    raw = f.read(limit + 1)

    if len(raw) > limit:
        return jsonify(error="Превышен лимит размера файла"), 413

    ext = Path(f.filename).suffix.lower()
    allowed = {
        ".txt", ".md", ".csv", ".json", ".pdf",
        ".docx", ".xlsx", ".png", ".jpg", ".jpeg", ".webp"
    }

    if ext not in allowed:
        return jsonify(error="Этот формат пока не поддерживается"), 415

    stored = secrets.token_hex(16) + ext
    (UPLOAD_DIR / stored).write_bytes(raw)

    con = db()
    con.execute("""
        INSERT INTO uploads(user_id,original_name,stored_name,size,created_at)
        VALUES(?,?,?,?,?)
    """, (
        session["user_id"],
        Path(f.filename).name,
        stored,
        len(raw),
        now()
    ))
    con.commit()
    con.close()

    return jsonify(message="Файл загружен", name=Path(f.filename).name)

@app.post("/api/image")
@login_required
def image():
    if not csrf_valid():
        return jsonify(error="Обнови страницу"), 403

    api_key = os.getenv("GEMINI_API_KEY")
    model = GEMINI_MODEL.strip()

    if not api_key or not model:
        return jsonify(error="Настрой GEMINI_API_KEY и GEMINI_IMAGE_MODEL в .env"), 503

    prompt = str((request.get_json(silent=True) or {}).get("prompt", "")).strip()

    if not prompt or len(prompt) > 3000:
        return jsonify(error="Напиши описание изображения"), 400

    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

        response = requests.post(
            url,
            params={"key": api_key},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"responseModalities": ["TEXT", "IMAGE"]}
            },
            timeout=120
        )

        if response.status_code >= 400:
            app.logger.error("Gemini API: %s", response.text[:300])
            return jsonify(error="Ошибка Gemini API или недоступная модель"), 502

        parts = response.json().get("candidates", [{}])[0].get("content", {}).get("parts", [])

        for part in parts:
            image = part.get("inlineData") or part.get("inline_data")

            if image and image.get("data"):
                return jsonify(
                    image_data=image["data"],
                    mime_type=image.get("mimeType", "image/png")
                )

        return jsonify(error="Модель не вернула изображение"), 502

    except requests.Timeout:
        return jsonify(error="Истекло время генерации"), 504
    except Exception:
        app.logger.exception("Image generation error")
        return jsonify(error="Ошибка генерации"), 500

@app.post("/api/logout")
@login_required
def logout():
    if not csrf_valid():
        return jsonify(error="Обнови страницу"), 403

    session.clear()
    return jsonify(redirect="/")

@app.errorhandler(413)
def too_large(error):
    return jsonify(error="Файл слишком большой"), 413

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
