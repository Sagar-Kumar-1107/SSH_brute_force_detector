"""SQLite persistence layer for normalized SSH events and brute-force alerts."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from python_engine.detector import Alert, QUALIFYING_FAILURE_TYPES
from python_engine.parser import NormalizedEvent

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    event_type TEXT NOT NULL,
    raw_message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_events_ip_time
    ON events(source_ip, event_time);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    failure_count INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


class DetectorDatabase:
    """Parameterized SQLite storage for SSH events and detection alerts."""

    def __init__(self, db_path: str | Path = "data/detector.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA_SQL)
        self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> "DetectorDatabase":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def insert_event(self, event: NormalizedEvent, *, commit: bool = True) -> int:
        """Insert a normalized SSH event and return its row ID."""
        event_time = event.timestamp or datetime.now(timezone.utc).isoformat()
        cursor = self._conn.execute(
            """
            INSERT INTO events (event_time, source_ip, username, event_type, raw_message)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                event_time,
                event.source_ip,
                event.username,
                event.event_type,
                event.raw_message,
            ),
        )
        if commit:
            self._conn.commit()
        return int(cursor.lastrowid)

    def insert_alert(self, alert: Alert, *, commit: bool = True) -> int:
        """Insert a triggered brute-force alert and return its row ID."""
        cursor = self._conn.execute(
            """
            INSERT INTO alerts (
                source_ip, first_seen, last_seen, failure_count,
                window_seconds, severity, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.source_ip,
                alert.first_seen,
                alert.last_seen,
                alert.failure_count,
                alert.window_seconds,
                alert.severity,
                alert.status,
            ),
        )
        if commit:
            self._conn.commit()
        return int(cursor.lastrowid)

    def commit(self) -> None:
        """Commit pending database transactions."""
        self._conn.commit()

    def get_summary(self) -> dict[str, int]:
        """Return aggregate counts for dashboard summary cards."""
        total_events = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        open_alerts = self._conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status = ?", ("open",)
        ).fetchone()[0]
        total_alerts = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        unique_ips = self._conn.execute(
            "SELECT COUNT(DISTINCT source_ip) FROM events WHERE source_ip IS NOT NULL"
        ).fetchone()[0]
        return {
            "total_events": int(total_events),
            "open_alerts": int(open_alerts),
            "total_alerts": int(total_alerts),
            "unique_ips": int(unique_ips),
        }

    def get_recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return most recent alerts ordered newest first."""
        rows = self._conn.execute(
            """
            SELECT id, source_ip, first_seen, last_seen, failure_count,
                   window_seconds, severity, status, created_at
            FROM alerts
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_top_offending_ips(self, limit: int = 10) -> list[dict[str, Any]]:
        """Return source IPs with the highest qualifying failure counts."""
        failure_types = tuple(sorted(QUALIFYING_FAILURE_TYPES))
        placeholders = ", ".join("?" for _ in failure_types)
        rows = self._conn.execute(
            f"""
            SELECT source_ip,
                   COUNT(*) AS failure_count,
                   MAX(event_time) AS last_seen
            FROM events
            WHERE source_ip IS NOT NULL
              AND event_type IN ({placeholders})
            GROUP BY source_ip
            ORDER BY failure_count DESC, source_ip ASC
            LIMIT ?
            """,
            (*failure_types, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_recent_events(
        self,
        *,
        limit: int = 100,
        event_type: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Return recent events with optional parameterized filters."""
        clauses: list[str] = []
        params: list[Any] = []

        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if source_ip:
            clauses.append("source_ip = ?")
            params.append(source_ip)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        rows = self._conn.execute(
            f"""
            SELECT id, event_time, source_ip, username, event_type, raw_message, created_at
            FROM events
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            tuple(params),
        ).fetchall()
        return [dict(row) for row in rows]
