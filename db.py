import os
import re
import copy
import json
import hmac
import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional, List, Dict, Any, Iterator


def _resolve_db_path() -> str:
    env_path = os.environ.get("DB_PATH", "").strip()
    if env_path:
        return env_path
    if os.environ.get("K_SERVICE"):
        return "/tmp/scam_radar.db"
    return os.path.join(os.path.dirname(__file__), "scam_radar.db")


DB_PATH = _resolve_db_path()
SESSION_DAYS = 30
SCAN_RETENTION_DAYS = 30
CALL_MAX_SESSIONS_PER_DAY = 5
CALL_MAX_DURATION_SECONDS = 300  # 5 minutes
ALLOWED_LANGUAGES = {"en", "hi", "mr"}
ALLOWED_AVATARS = {"initial", "shield", "glasses", "compass", "radar", "crest"}
_DUMMY_SCRYPT_SALT = b"scam_radar_dummy"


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

            CREATE TABLE IF NOT EXISTS call_sessions (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                day_utc TEXT NOT NULL,
                started_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                ended_at TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_call_sessions_user_day ON call_sessions(user_id, day_utc);
            """
        )
        # Safe additive migration for existing DBs
        cols = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "avatar_id" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN avatar_id TEXT NOT NULL DEFAULT 'initial'")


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
    keys = row.keys()
    avatar_id = row["avatar_id"] if "avatar_id" in keys and row["avatar_id"] in ALLOWED_AVATARS else "initial"
    return {
        "id": row["id"],
        "name": row["name"],
        "email": row["email"],
        "preferred_language": row["preferred_language"],
        "avatar_id": avatar_id,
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
        if not row:
            # Perform dummy scrypt work so missing-email timing matches wrong-password timing
            hashlib.scrypt(password.encode("utf-8"), salt=_DUMMY_SCRYPT_SALT, n=2**14, r=8, p=1, dklen=32)
            return None
        if not verify_password(password, row["password_hash"]):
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
    avatar_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    fields = []
    values: List[Any] = []
    if name is not None and name.strip():
        fields.append("name = ?")
        values.append(name.strip())
    if preferred_language is not None and preferred_language in ALLOWED_LANGUAGES:
        fields.append("preferred_language = ?")
        values.append(preferred_language)
    if avatar_id is not None and avatar_id in ALLOWED_AVATARS:
        fields.append("avatar_id = ?")
        values.append(avatar_id)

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


def delete_user_account(user_id: int, current_password: str) -> bool:
    """Verify password in constant time, then delete all scans, call sessions, sessions, and the user."""
    with get_conn() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row or not verify_password(current_password, row["password_hash"]):
            return False
        conn.execute("DELETE FROM call_sessions WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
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


# --- Storage Masking & Scan History Operations ---
_DIGIT_RUN_RE = re.compile(r"\d{4,}")


def mask_digits_preserve_1930(text: str) -> str:
    """Mask any run of 4 or more digits (except 1930) so OTPs, card, phone, and account numbers are never stored."""
    if not text:
        return ""
    return _DIGIT_RUN_RE.sub(
        lambda m: "1930" if m.group(0) == "1930" else ("*" * len(m.group(0))),
        str(text),
    )


def mask_upi_id(upi: str) -> str:
    """Mask a UPI ID before storing in history."""
    s = str(upi or "").strip()
    if not s:
        return ""
    if "@" in s:
        local, handle = s.split("@", 1)
        prefix = mask_digits_preserve_1930(local[:2]) if len(local) > 2 else ""
        return f"{prefix}****@{mask_digits_preserve_1930(handle)}"
    return mask_digits_preserve_1930(s)


def _mask_extracted_dict(ext: Dict[str, Any]) -> None:
    if not isinstance(ext, dict):
        return
    if isinstance(ext.get("phones"), list):
        ext["phones"] = [mask_digits_preserve_1930(p) for p in ext["phones"]]
    if isinstance(ext.get("upi_ids"), list):
        ext["upi_ids"] = [mask_upi_id(u) for u in ext["upi_ids"]]


def sanitize_result_for_storage(result: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deep copy of result with sensitive digits, phones, and UPI IDs masked for DB storage only."""
    stored = copy.deepcopy(result or {})

    if "message_text" in stored and stored["message_text"]:
        stored["message_text"] = mask_digits_preserve_1930(stored["message_text"])
    if isinstance(stored.get("read"), dict):
        if stored["read"].get("message_text"):
            stored["read"]["message_text"] = mask_digits_preserve_1930(stored["read"]["message_text"])
        if stored["read"].get("sender"):
            stored["read"]["sender"] = mask_digits_preserve_1930(stored["read"]["sender"])
        _mask_extracted_dict(stored["read"])

    if stored.get("sender"):
        stored["sender"] = mask_digits_preserve_1930(stored["sender"])

    _mask_extracted_dict(stored.get("extracted"))
    if isinstance(stored.get("judge"), dict):
        _mask_extracted_dict(stored["judge"].get("extracted"))

    return stored


def save_scan(user_id: int, input_type: str, result: Dict[str, Any]) -> int:
    stored = sanitize_result_for_storage(result)
    judge = stored.get("judge") or {}
    message_text = (stored.get("message_text") or "").strip()
    preview = message_text[:180] + ("..." if len(message_text) > 180 else "")
    sender = stored.get("sender")
    risk_score = int(judge.get("risk_score") or 0)
    verdict = str(judge.get("verdict") or "SUSPICIOUS")
    scam_type = str(judge.get("scam_type") or "Other")
    language = str(stored.get("language") or "en")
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
                json.dumps(stored, ensure_ascii=False),
                now,
            ),
        )
        return int(cur.lastrowid)


def purge_expired_scans(days: int = SCAN_RETENTION_DAYS) -> int:
    """Delete scans and call session counts older than `days` days, plus expired auth sessions."""
    now = _utc_now()
    cutoff = (now - timedelta(days=days)).isoformat()
    now_iso = now.isoformat()
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,))
        conn.execute("DELETE FROM call_sessions WHERE started_at < ?", (cutoff,))
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_iso,))
        return cur.rowcount


# --- Call Mode Quota Operations (counts & timestamps only; NEVER audio or transcripts) ---
def start_call_session(user_id: int) -> Dict[str, Any]:
    now = _utc_now()
    now_iso = now.isoformat()
    today_utc = now.strftime("%Y-%m-%d")
    expires_iso = (now + timedelta(seconds=CALL_MAX_DURATION_SECONDS)).isoformat()

    with get_conn() as conn:
        # Close any expired active sessions for this user first
        conn.execute(
            "UPDATE call_sessions SET ended_at = expires_at WHERE user_id = ? AND ended_at IS NULL AND expires_at <= ?",
            (user_id, now_iso),
        )
        # Enforce 1 active session at a time
        active = conn.execute(
            "SELECT id FROM call_sessions WHERE user_id = ? AND ended_at IS NULL AND expires_at > ? LIMIT 1",
            (user_id, now_iso),
        ).fetchone()
        if active:
            return {"error": "active_session"}

        # Enforce 5 sessions per UTC day per user
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM call_sessions WHERE user_id = ? AND day_utc = ?",
            (user_id, today_utc),
        ).fetchone()
        used_today = int(row["c"]) if row else 0
        if used_today >= CALL_MAX_SESSIONS_PER_DAY:
            return {"error": "daily_limit", "used_today": used_today, "limit": CALL_MAX_SESSIONS_PER_DAY}

        session_id = secrets.token_urlsafe(16)
        conn.execute(
            """
            INSERT INTO call_sessions (id, user_id, day_utc, started_at, expires_at, ended_at)
            VALUES (?, ?, ?, ?, ?, NULL)
            """,
            (session_id, user_id, today_utc, now_iso, expires_iso),
        )
        return {
            "session_id": session_id,
            "expires_at": expires_iso,
            "used_today": used_today + 1,
            "limit": CALL_MAX_SESSIONS_PER_DAY,
            "max_duration_seconds": CALL_MAX_DURATION_SECONDS,
        }


def end_call_session(user_id: int, session_id: Optional[str] = None) -> None:
    now_iso = _iso_now()
    with get_conn() as conn:
        if session_id:
            conn.execute(
                "UPDATE call_sessions SET ended_at = ? WHERE id = ? AND user_id = ? AND ended_at IS NULL",
                (now_iso, session_id, user_id),
            )
        else:
            conn.execute(
                "UPDATE call_sessions SET ended_at = ? WHERE user_id = ? AND ended_at IS NULL",
                (now_iso, user_id),
            )


def get_call_quota(user_id: int) -> Dict[str, Any]:
    now = _utc_now()
    now_iso = now.isoformat()
    today_utc = now.strftime("%Y-%m-%d")
    with get_conn() as conn:
        conn.execute(
            "UPDATE call_sessions SET ended_at = expires_at WHERE user_id = ? AND ended_at IS NULL AND expires_at <= ?",
            (user_id, now_iso),
        )
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM call_sessions WHERE user_id = ? AND day_utc = ?",
            (user_id, today_utc),
        ).fetchone()
        active = conn.execute(
            "SELECT id FROM call_sessions WHERE user_id = ? AND ended_at IS NULL AND expires_at > ? LIMIT 1",
            (user_id, now_iso),
        ).fetchone()
        return {
            "used_today": int(row["c"]) if row else 0,
            "limit": CALL_MAX_SESSIONS_PER_DAY,
            "has_active": bool(active),
            "max_duration_seconds": CALL_MAX_DURATION_SECONDS,
        }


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
