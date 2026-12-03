"""End-to-end integration, false-positive, and throughput benchmark tests."""

from __future__ import annotations

import importlib.util
import tempfile
import time
import unittest
from pathlib import Path

from python_engine.database import DetectorDatabase
from python_engine.main import PipelineConfig, run_pipeline

FLASK_AVAILABLE = importlib.util.find_spec("flask") is not None


class TestEndToEndIntegration(unittest.TestCase):
    def test_full_pipeline_all_sample_logs_to_sqlite_and_dashboard(self) -> None:
        sample_files = sorted(Path("sample_logs").glob("*.log"))
        self.assertGreaterEqual(len(sample_files), 4)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "e2e.db"
            total_events = 0
            total_alerts = 0

            for log_file in sample_files:
                events, alerts = run_pipeline(
                    log_path=log_file,
                    db_path=db_path,
                    follow=False,
                )
                total_events += events
                total_alerts += len(alerts)

            self.assertGreater(total_events, 15)
            self.assertEqual(total_alerts, 1)

            with DetectorDatabase(db_path) as db:
                summary = db.get_summary()
                self.assertEqual(summary["total_events"], total_events)
                self.assertEqual(summary["total_alerts"], total_alerts)
                self.assertGreaterEqual(summary["unique_ips"], 3)

            if FLASK_AVAILABLE:
                from dashboard.app import create_app

                app = create_app(db_path=db_path)
                client = app.test_client()
                resp = client.get("/")
                self.assertEqual(resp.status_code, 200)
                html = resp.get_data(as_text=True)
                self.assertIn("192.0.2.25", html)

                api_resp = client.get("/api/summary")
                self.assertEqual(api_resp.status_code, 200)
                self.assertEqual(api_resp.get_json()["summary"]["total_events"], total_events)

    def test_benign_traffic_produces_zero_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = tmp / "benign.log"
            db_path = tmp / "benign.db"
            lines = [
                "2026-12-03T10:00:01Z host sshd[100]: Accepted publickey for ops from 198.51.100.50 port 51001 ssh2",
                "2026-12-03T10:00:10Z host sshd[101]: Failed password for ops from 198.51.100.50 port 51002 ssh2",
                "2026-12-03T10:00:20Z host sshd[102]: Accepted password for ops from 198.51.100.50 port 51003 ssh2",
                # Allowlisted IP with 6 failures should not trigger an alert
                *[
                    f"2026-12-03T10:01:{i:02d}Z host sshd[{200+i}]: Failed password for root from 127.0.0.1 port 5200{i} ssh2"
                    for i in range(6)
                ],
            ]
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            events, alerts = run_pipeline(
                log_path=log_path,
                db_path=db_path,
                config=PipelineConfig(allowlist=["127.0.0.1", "::1"]),
            )
            self.assertEqual(events, len(lines))
            self.assertEqual(alerts, [])

    def test_throughput_benchmark_1200_lines(self) -> None:
        line_count = 1200
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = tmp / "bench.log"
            db_path = tmp / "bench.db"

            generated = []
            for idx in range(line_count):
                ip_last = (idx % 5) + 10
                sec = idx % 60
                minute = (idx // 60) % 60
                generated.append(
                    f"2026-12-03T11:{minute:02d}:{sec:02d}Z host sshd[{1000+idx}]: "
                    f"Failed password for admin from 203.0.113.{ip_last} port {40000+idx} ssh2"
                )
            log_path.write_text("\n".join(generated) + "\n", encoding="utf-8")

            start = time.perf_counter()
            events, alerts = run_pipeline(log_path=log_path, db_path=db_path)
            elapsed = time.perf_counter() - start

            self.assertEqual(events, line_count)
            self.assertGreaterEqual(len(alerts), 1)
            self.assertLess(elapsed, 5.0)


if __name__ == "__main__":
    unittest.main()
