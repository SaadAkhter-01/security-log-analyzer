import json
import sqlite3
from pathlib import Path
from typing import Any


def init_db(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            row_number INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL,
            event_type TEXT NOT NULL,
            username TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            message TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            username TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            evidence_rows_json TEXT NOT NULL,
            description TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS run_summaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            total_valid_events INTEGER NOT NULL,
            total_rejected_rows INTEGER NOT NULL,
            total_alerts INTEGER NOT NULL,
            reason_counts_json TEXT NOT NULL
        )
        """
    )

    conn.commit()
    return conn


def save_run_to_sqlite(
    db_path: str | Path,
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    total_valid: int,
    total_rejected: int,
    reason_counts: dict[str, int],
) -> None:
    conn = init_db(db_path)
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM events")
        cur.execute("DELETE FROM alerts")
        cur.execute("DELETE FROM run_summaries")

        for ev in events:
            cur.execute(
                """
                INSERT INTO events (row_number, timestamp, source, event_type, username, source_ip, message)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["row_number"],
                    ev["timestamp"],
                    ev["source"],
                    ev["event_type"],
                    ev["username"],
                    ev["source_ip"],
                    ev["message"],
                ),
            )

        for al in alerts:
            cur.execute(
                """
                INSERT INTO alerts (rule_name, severity, username, source_ip, timestamp, evidence_rows_json, description)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    al["rule_name"],
                    al["severity"],
                    al["username"],
                    al["source_ip"],
                    al["timestamp"],
                    json.dumps(al["evidence_rows"]),
                    al["description"],
                ),
            )

        cur.execute(
            """
            INSERT INTO run_summaries (total_valid_events, total_rejected_rows, total_alerts, reason_counts_json)
            VALUES (?, ?, ?, ?)
            """,
            (total_valid, total_rejected, len(alerts), json.dumps(reason_counts)),
        )

        conn.commit()
    finally:
        conn.close()
