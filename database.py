import sqlite3
from datetime import datetime

DB_PATH = "phishlens_history.db"


def init_db():
    """Creates the scan history table if it does not exist."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                source_type TEXT NOT NULL,
                target_url TEXT NOT NULL,
                final_url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                score INTEGER NOT NULL,
                findings TEXT NOT NULL
            )
            """
        )


def save_scan(source_type: str, result: dict):
    """Saves a completed URL analysis record to SQLite."""
    init_db()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    findings_text = " | ".join(result["reasons"])
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scans (scanned_at, source_type, target_url, final_url, verdict, score, findings)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                source_type,
                result["original_url"],
                result["final_url"],
                result["verdict"],
                result["score"],
                findings_text,
            ),
        )


def fetch_history() -> list[dict]:
    """Returns all saved scans ordered from newest to oldest."""
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]


def clear_history():
    """Deletes all saved scan records."""
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM scans")