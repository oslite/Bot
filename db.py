import sqlite3
import os
import time
import secrets
import threading

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data.db")

_lock = threading.Lock()


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def initialize():
    with _lock:
        conn = _connect()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                value TEXT UNIQUE NOT NULL,
                discord_id INTEGER,
                hwid TEXT,
                activated_at REAL,
                expires_at REAL,
                status TEXT NOT NULL DEFAULT 'available'
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token TEXT UNIQUE NOT NULL,
                discord_id INTEGER NOT NULL,
                created_at REAL NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                used INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_keys_status ON keys(status);
            CREATE INDEX IF NOT EXISTS idx_keys_discord ON keys(discord_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token);
            CREATE INDEX IF NOT EXISTS idx_sessions_discord ON sessions(discord_id);
        """)
        conn.commit()
        conn.close()


def generate_keys(count):
    keys = []
    with _lock:
        conn = _connect()
        for _ in range(count):
            value = "-".join(secrets.token_hex(2).upper() for _ in range(4))
            try:
                conn.execute("INSERT INTO keys (value) VALUES (?)", (value,))
                keys.append(value)
            except sqlite3.IntegrityError:
                pass
        conn.commit()
        conn.close()
    return keys


def user_has_key(discord_id):
    with _lock:
        conn = _connect()
        row = conn.execute(
            "SELECT id FROM keys WHERE discord_id = ? AND status IN ('assigned', 'active')",
            (discord_id,),
        ).fetchone()
        conn.close()
        return row is not None


def assign_key(key, discord_id):
    with _lock:
        conn = _connect()
        conn.execute(
            "UPDATE keys SET discord_id = ?, status = 'assigned' WHERE value = ? AND status = 'available'",
            (discord_id, key),
        )
        conn.commit()
        conn.close()


def load_keys_file(path):
    if not os.path.exists(path):
        return 0
    with open(path, "r") as f:
        keys = [line.strip() for line in f if line.strip()]
    return import_keys(keys)


def import_keys(key_list):
    imported = 0
    with _lock:
        conn = _connect()
        for k in key_list:
            k = k.strip()
            if not k:
                continue
            try:
                conn.execute("INSERT INTO keys (value, status) VALUES (?, 'available')", (k,))
                imported += 1
            except sqlite3.IntegrityError:
                pass
        conn.commit()
        conn.close()
    return imported


def create_session(discord_id):
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        conn = _connect()
        conn.execute(
            "UPDATE sessions SET used = 1 WHERE discord_id = ? AND used = 0 AND completed = 0",
            (discord_id,),
        )
        conn.execute(
            "INSERT INTO sessions (token, discord_id, created_at) VALUES (?, ?, ?)",
            (token, discord_id, now),
        )
        conn.commit()
        conn.close()
    return token


def complete_session(token):
    now = time.time()
    with _lock:
        conn = _connect()
        row = conn.execute(
            "SELECT id, discord_id, created_at, completed, used FROM sessions WHERE token = ?",
            (token,),
        ).fetchone()

        if not row:
            conn.close()
            return None, "invalid"
        if row["used"]:
            conn.close()
            return None, "already_used"
        if row["completed"]:
            conn.close()
            return None, "already_completed"
        if now - row["created_at"] > 900:
            conn.close()
            return None, "expired"

        conn.execute("UPDATE sessions SET completed = 1 WHERE id = ?", (row["id"],))

        key_row = conn.execute(
            "SELECT id, value FROM keys WHERE status = 'available' ORDER BY id ASC LIMIT 1"
        ).fetchone()

        if not key_row:
            conn.execute("UPDATE sessions SET completed = 0 WHERE id = ?", (row["id"],))
            conn.commit()
            conn.close()
            return None, "no_keys"

        conn.execute(
            "UPDATE keys SET discord_id = ?, status = 'assigned' WHERE id = ?",
            (row["discord_id"], key_row["id"]),
        )
        conn.execute("UPDATE sessions SET used = 1 WHERE id = ?", (row["id"],))
        conn.commit()
        conn.close()
        return {"key": key_row["value"], "discord_id": row["discord_id"]}, "ok"


ACCESS_DURATION = 96 * 3600


def auth_check(key, hwid):
    now = time.time()
    with _lock:
        conn = _connect()
        conn.execute(
            "UPDATE keys SET status = 'expired' WHERE status = 'active' AND expires_at < ?",
            (now,),
        )

        row = conn.execute(
            "SELECT id, discord_id, hwid, activated_at, expires_at, status FROM keys WHERE value = ?",
            (key,),
        ).fetchone()

        if not row:
            conn.close()
            return {"status": "invalid"}

        if row["status"] == "revoked":
            conn.close()
            return {"status": "revoked"}

        if row["status"] == "expired":
            conn.close()
            return {"status": "expired"}

        if row["status"] == "available":
            conn.close()
            return {"status": "not_redeemed"}

        if row["status"] == "assigned":
            expires = now + ACCESS_DURATION
            conn.execute(
                "UPDATE keys SET hwid = ?, activated_at = ?, expires_at = ?, status = 'active' WHERE id = ?",
                (hwid, now, expires, row["id"]),
            )
            conn.commit()
            conn.close()
            return {"status": "ok", "remaining": int(ACCESS_DURATION)}

        if row["hwid"] and row["hwid"] != hwid:
            conn.close()
            return {"status": "hwid_mismatch"}

        if now > row["expires_at"]:
            conn.execute("UPDATE keys SET status = 'expired' WHERE id = ?", (row["id"],))
            conn.commit()
            conn.close()
            return {"status": "expired"}

        remaining = int(row["expires_at"] - now)
        conn.close()
        return {"status": "ok", "remaining": remaining}


def get_user_status(discord_id):
    now = time.time()
    with _lock:
        conn = _connect()
        conn.execute(
            "UPDATE keys SET status = 'expired' WHERE status = 'active' AND expires_at < ?",
            (now,),
        )
        conn.commit()
        row = conn.execute(
            "SELECT value, hwid, activated_at, expires_at, status FROM keys WHERE discord_id = ? ORDER BY id DESC LIMIT 1",
            (discord_id,),
        ).fetchone()
        conn.close()
        if not row:
            return None
        result = dict(row)
        if result["status"] == "active" and result["expires_at"]:
            result["remaining"] = max(0, result["expires_at"] - now)
        return result


def get_stats():
    with _lock:
        conn = _connect()
        now = time.time()
        conn.execute(
            "UPDATE keys SET status = 'expired' WHERE status = 'active' AND expires_at < ?",
            (now,),
        )
        conn.commit()
        total = conn.execute("SELECT COUNT(*) FROM keys").fetchone()[0]
        available = conn.execute("SELECT COUNT(*) FROM keys WHERE status = 'available'").fetchone()[0]
        assigned = conn.execute("SELECT COUNT(*) FROM keys WHERE status = 'assigned'").fetchone()[0]
        active = conn.execute("SELECT COUNT(*) FROM keys WHERE status = 'active'").fetchone()[0]
        expired = conn.execute("SELECT COUNT(*) FROM keys WHERE status = 'expired'").fetchone()[0]
        revoked = conn.execute("SELECT COUNT(*) FROM keys WHERE status = 'revoked'").fetchone()[0]
        conn.close()
        return {
            "total": total, "available": available, "assigned": assigned,
            "active": active, "expired": expired, "revoked": revoked,
        }


def revoke_key(key):
    with _lock:
        conn = _connect()
        cur = conn.execute("UPDATE keys SET status = 'revoked' WHERE value = ?", (key,))
        conn.commit()
        affected = cur.rowcount
        conn.close()
        return affected > 0


def lookup_key(key):
    with _lock:
        conn = _connect()
        row = conn.execute(
            "SELECT value, discord_id, hwid, activated_at, expires_at, status FROM keys WHERE value = ?",
            (key,),
        ).fetchone()
        conn.close()
        return dict(row) if row else None


def lookup_user_keys(discord_id):
    with _lock:
        conn = _connect()
        rows = conn.execute(
            "SELECT value, hwid, activated_at, expires_at, status FROM keys WHERE discord_id = ?",
            (discord_id,),
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
