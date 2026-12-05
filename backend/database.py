import sqlite3
from pathlib import Path

DATABASE_PATH = Path(__file__).resolve().parent / "phishguard.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            prediction TEXT NOT NULL,
            phishing_probability REAL NOT NULL,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


def save_scan(url, prediction, probability):
    connection = get_connection()

    connection.execute("""
        INSERT INTO scan_history
        (url, prediction, phishing_probability)
        VALUES (?, ?, ?)
    """, (url, prediction, probability))

    connection.commit()
    connection.close()


def get_history():
    connection = get_connection()

    records = connection.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
    """).fetchall()

    connection.close()

    return [dict(record) for record in records]


def get_statistics():
    connection = get_connection()

    total = connection.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

    phishing = connection.execute("""
        SELECT COUNT(*) FROM scan_history
        WHERE prediction = 'Phishing'
    """).fetchone()[0]

    legitimate = connection.execute("""
        SELECT COUNT(*) FROM scan_history
        WHERE prediction = 'Legitimate'
    """).fetchone()[0]

    connection.close()

    rate = round((phishing / total) * 100, 2) if total else 0

    return {
        "total_scans": total,
        "phishing_detected": phishing,
        "legitimate_urls": legitimate,
        "phishing_share": rate
    }


def delete_history():
    connection = get_connection()

    connection.execute("DELETE FROM scan_history")

    connection.commit()
    connection.close()