import sqlite3
import os

DB_PATH = os.environ.get(
    "DB_PATH",
    os.path.join(os.path.dirname(__file__), "instance", "ctf.db"),
)


def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    NOT NULL UNIQUE,
            password_hash TEXT    NOT NULL,
            created_at    DATETIME DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS solves (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id      INTEGER NOT NULL REFERENCES users(id),
            challenge_id TEXT    NOT NULL,
            solved_at    DATETIME DEFAULT (datetime('now')),
            UNIQUE(user_id, challenge_id)
        );
    """)
    db.commit()
    db.close()


def create_user(username: str, password_hash: str):
    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        db.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        db.close()


def get_user_by_username(username: str):
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    db.close()
    return dict(row) if row else None


def get_user_by_id(user_id: int):
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    db.close()
    return dict(row) if row else None


def record_solve(user_id: int, challenge_id: str):
    db = get_db()
    try:
        db.execute(
            "INSERT OR IGNORE INTO solves (user_id, challenge_id) VALUES (?, ?)",
            (user_id, challenge_id),
        )
        db.commit()
    finally:
        db.close()


def get_user_solves(user_id: int) -> list:
    db = get_db()
    rows = db.execute(
        "SELECT challenge_id FROM solves WHERE user_id = ?", (user_id,)
    ).fetchall()
    db.close()
    return [r["challenge_id"] for r in rows]


def get_scoreboard() -> list:
    """Return all users ranked by solve count, then by earliest last solve."""
    db = get_db()
    rows = db.execute("""
        SELECT u.username,
               COUNT(s.id)      AS solves,
               MAX(s.solved_at) AS last_solve
        FROM users u
        LEFT JOIN solves s ON s.user_id = u.id
        GROUP BY u.id
        ORDER BY solves DESC, last_solve ASC
    """).fetchall()
    db.close()
    return [dict(r) for r in rows]
