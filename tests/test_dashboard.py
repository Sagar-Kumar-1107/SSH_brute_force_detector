"""Smoke tests for the read-only Flask dashboard."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

from python_engine.database import DetectorDatabase
from python_engine.detector import Alert
from python_engine.parser import NormalizedEvent

FLASK_AVAILABLE = importlib.util.find_spec("flask") is not None


@unittest.skipUnless(FLASK_AVAILABLE, "flask is not installed in this Python interpreter")
class TestDashboardSmoke(unittest.TestCase):
    def test_routes_return_200_and_escape_html(self) -> None:
        from dashboard.app import create_app

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "dash.db"
            with DetectorDatabase(db_path) as db:
                db.insert_event(
                    NormalizedEvent(
                        timestamp="2026-12-03T10:15:01+00:00",
                        source_ip="192.0.2.25",
                        username="<script>alert(1)</script>",
                        event_type="failed_password",
                        raw_message="Failed password for <script>alert(1)</script> from 192.0.2.25",
                    )
                )
                db.insert_alert(
                    Alert(
                        source_ip="192.0.2.25",
                        first_seen="2026-12-03T10:15:01+00:00",
                        last_seen="2026-12-03T10:15:35+00:00",
                        failure_count=5,
                        window_seconds=60,
                        severity="medium",
                    )
                )

            app = create_app(db_path=db_path)
            client = app.test_client()

            health_resp = client.get("/health")
            self.assertEqual(health_resp.status_code, 200)
            self.assertEqual(health_resp.get_json(), {"status": "ok"})

            api_resp = client.get("/api/summary")
            self.assertEqual(api_resp.status_code, 200)
            payload = api_resp.get_json()
            self.assertEqual(payload["summary"]["total_events"], 1)
            self.assertEqual(payload["summary"]["open_alerts"], 1)

            page_resp = client.get("/")
            self.assertEqual(page_resp.status_code, 200)
            html = page_resp.get_data(as_text=True)
            self.assertIn("192.0.2.25", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

            filtered_resp = client.get("/?event_type=failed_password&source_ip=192.0.2.25")
            self.assertEqual(filtered_resp.status_code, 200)
            self.assertIn("192.0.2.25", filtered_resp.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
