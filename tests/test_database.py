"""Unit tests for SQLite persistence in python_engine.database."""

from __future__ import annotations

import io
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from python_engine.database import DetectorDatabase
from python_engine.detector import Alert
from python_engine.main import main
from python_engine.parser import NormalizedEvent


class TestDetectorDatabase(unittest.TestCase):
    def test_schema_and_persistence_across_restarts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "detector.db"

            with DetectorDatabase(db_path) as db:
                event1 = NormalizedEvent(
                    timestamp="2026-12-03T10:15:01+00:00",
                    source_ip="192.0.2.25",
                    username="root",
                    event_type="failed_password",
                    raw_message="Failed password for root from 192.0.2.25",
                )
                event2 = NormalizedEvent(
                    timestamp=None,
                    source_ip=None,
                    username=None,
                    event_type="parse_error",
                    raw_message="malformed line <script>alert(1)</script>",
                )
                alert = Alert(
                    source_ip="192.0.2.25",
                    first_seen="2026-12-03T10:15:01+00:00",
                    last_seen="2026-12-03T10:15:35+00:00",
                    failure_count=5,
                    window_seconds=60,
                    severity="medium",
                )
                db.insert_event(event1)
                db.insert_event(event2)
                db.insert_alert(alert)

            # Re-open in a fresh instance to verify persistence
            with DetectorDatabase(db_path) as db2:
                summary = db2.get_summary()
                self.assertEqual(summary["total_events"], 2)
                self.assertEqual(summary["open_alerts"], 1)
                self.assertEqual(summary["total_alerts"], 1)
                self.assertEqual(summary["unique_ips"], 1)

                alerts = db2.get_recent_alerts()
                self.assertEqual(len(alerts), 1)
                self.assertEqual(alerts[0]["source_ip"], "192.0.2.25")
                self.assertEqual(alerts[0]["failure_count"], 5)

                top_ips = db2.get_top_offending_ips()
                self.assertEqual(len(top_ips), 1)
                self.assertEqual(top_ips[0]["source_ip"], "192.0.2.25")
                self.assertEqual(top_ips[0]["failure_count"], 1)

                filtered = db2.get_recent_events(event_type="failed_password", source_ip="192.0.2.25")
                self.assertEqual(len(filtered), 1)
                self.assertEqual(filtered[0]["username"], "root")

            # Verify index exists
            conn = sqlite3.connect(str(db_path))
            indexes = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            conn.close()
            self.assertIn("idx_events_ip_time", indexes)

    def test_parameterized_queries_resist_sql_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "sqli.db"
            with DetectorDatabase(db_path) as db:
                evil_user = "admin'; DROP TABLE events;--"
                db.insert_event(
                    NormalizedEvent(
                        timestamp="2026-12-03T10:15:01+00:00",
                        source_ip="198.51.100.10",
                        username=evil_user,
                        event_type="invalid_user",
                        raw_message="Invalid user admin'; DROP TABLE events;--",
                    )
                )
                rows = db.get_recent_events(source_ip="198.51.100.10' OR '1'='1")
                self.assertEqual(rows, [])
                self.assertEqual(db.get_summary()["total_events"], 1)

    def test_main_cli_persists_events_and_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "pipeline.db"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "--file",
                        "sample_logs/failed_password.log",
                        "--db",
                        str(db_path),
                    ]
                )
            self.assertEqual(rc, 0)
            with DetectorDatabase(db_path) as db:
                summary = db.get_summary()
                self.assertGreaterEqual(summary["total_events"], 5)
                self.assertGreaterEqual(summary["open_alerts"], 1)


if __name__ == "__main__":
    unittest.main()
