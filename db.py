import os
import json
import hmac
import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any, Iterator

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "scam_radar.db"))
SESSION_DAYS = 30
ALLOWED_LANGUAGES = {"en", "hi", "mr"}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_now() -> str:
    return _utc_now().isoformat()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                preferred_language TEXT NOT NULL DEFAULT 'en',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                input_type TEXT NOT NULL,
                message_preview TEXT NOT NULL,
                sender TEXT,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                scam_type TEXT NOT NULL,
                language TEXT NOT NULL,
                result_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
            """
        )


# --- Password & Token Hashing (stdlib scrypt + SHA-256) ---
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${key.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_hex, key_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(key_hex)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _serialize_user(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "email": row["email"],
        "preferred_language": row["preferred_language"],
        "created_at": row["created_at"],
    }


# --- User Operations ---
def create_user(name: str, email: str, password: str, preferred_language: str = "en") -> Dict[str, Any]:
    clean_email = email.strip().lower()
    clean_name = name.strip()
    lang = preferred_language if preferred_language in ALLOWED_LANGUAGES else "en"
    pw_hash = hash_password(password)
    now = _iso_now()

    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO users (name, email, password_hash, preferred_language, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (clean_name, clean_email, pw_hash, lang, now),
        )
        user_id = cur.lastrowid
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _serialize_user(row)


def authenticate_user(email: str, password: str) -> Optional[Dict[str, Any]]:
    clean_email = email.strip().lower()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            return None
        return _serialize_user(row)


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _serialize_user(row) if row else None


def update_user_profile(
    user_id: int,
    name: Optional[str] = None,
    preferred_language: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    fields = []
    values: List[Any] = []
    if name is not None and name.strip():
        fields.append("name = ?")
        values.append(name.strip())
    if preferred_language is not None and preferred_language in ALLOWED_LANGUAGES:
        fields.append("preferred_language = ?")
        values.append(preferred_language)

    if not fields:
        return get_user_by_id(user_id)

    values.append(user_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", values)
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _serialize_user(row) if row else None


def change_user_password(
    user_id: int,
    current_password: str,
    new_password: str,
    keep_token_hash: Optional[str] = None,
) -> bool:
    with get_conn() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or not verify_password(current_password, row["password_hash"]):
            return False
        new_hash = hash_password(new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
        if keep_token_hash:
            conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                (user_id, keep_token_hash),
            )
        else:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        return True


# --- Session Operations ---
def create_session(user_id: int) -> str:
    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_token(raw_token)
    now = _utc_now()
    expires = now + timedelta(days=SESSION_DAYS)

    with get_conn() as conn:
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash, user_id, now.isoformat(), expires.isoformat()),
        )
    return raw_token


def get_user_by_session_token(raw_token: Optional[str]) -> Optional[Dict[str, Any]]:
    if not raw_token:
        return None
    token_hash = _hash_token(raw_token)
    now_iso = _iso_now()
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT u.* FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_hash, now_iso),
        ).fetchone()
        if not row:
            return None
        return _serialize_user(row)


def delete_session(raw_token: Optional[str]) -> None:
    if not raw_token:
        return
    token_hash = _hash_token(raw_token)
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


def get_token_hash(raw_token: Optional[str]) -> Optional[str]:
    return _hash_token(raw_token) if raw_token else None


# --- Scan History Operations ---
def save_scan(user_id: int, input_type: str, result: Dict[str, Any]) -> int:
    judge = result.get("judge") or {}
    message_text = (result.get("message_text") or "").strip()
    preview = message_text[:180] + ("..." if len(message_text) > 180 else "")
    sender = result.get("sender")
    risk_score = int(judge.get("risk_score") or 0)
    verdict = str(judge.get("verdict") or "SUSPICIOUS")
    scam_type = str(judge.get("scam_type") or "Other")
    language = str(result.get("language") or "en")
    now = _iso_now()

    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                user_id, input_type, message_preview, sender,
                risk_score, verdict, scam_type, language, result_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                input_type,
                preview,
                sender,
                risk_score,
                verdict,
                scam_type,
                language,
                json.dumps(result, ensure_ascii=False),
                now,
            ),
        )
        return int(cur.lastrowid)


def list_scans(user_id: int, limit: int = 50) -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT id, input_type, message_preview, sender, risk_score,
                   verdict, scam_type, language, created_at
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_scan(user_id: int, scan_id: int) -> Optional[Dict[str, Any]]:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ? AND user_id = ?",
            (scan_id, user_id),
        ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["result"] = json.loads(data.pop("result_json"))
        return data


def delete_scan(user_id: int, scan_id: int) -> bool:
    with get_conn() as conn:
        cur = conn.execute(
            "DELETE FROM scans WHERE id = ? AND user_id = ?",
            (scan_id, user_id),
        )
        return cur.rowcount > 0


def clear_scans(user_id: int) -> int:
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
        return cur.rowcount


def count_scans(user_id: int) -> int:
    with get_conn() as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM scans WHERE user_id = ?", (user_id,)).fetchone()
        return int(row["c"]) if row else 0
