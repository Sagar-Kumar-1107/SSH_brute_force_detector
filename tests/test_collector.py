"""Unit tests for python_engine.collector and python_engine.main CLI pipeline."""

from __future__ import annotations

import io
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from python_engine.collector import LogFileCollector
from python_engine.main import main, run_pipeline


class TestLogFileCollector(unittest.TestCase):
    def test_static_read_sample_log(self) -> None:
        sample_path = Path("sample_logs/failed_password.log")
        collector = LogFileCollector(sample_path)
        lines = list(collector.read_static())
        self.assertGreaterEqual(len(lines), 5)
        self.assertTrue(all(isinstance(line, str) for line in lines))

    def test_state_persists_across_restarts_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = tmp / "auth.log"
            state_path = tmp / "state.json"
            log_path.write_text("line1\nline2\n", encoding="utf-8")

            first = LogFileCollector(log_path, state_path=state_path)
            self.assertEqual(first.read_new_lines(), ["line1", "line2"])

            # Restart with same state_path: no duplicates
            second = LogFileCollector(log_path, state_path=state_path)
            self.assertEqual(second.read_new_lines(), [])

            # Append new line: only new line is read
            with log_path.open("a", encoding="utf-8") as handle:
                handle.write("line3\n")
            self.assertEqual(second.read_new_lines(), ["line3"])

    def test_truncation_resets_offset(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = tmp / "auth.log"
            state_path = tmp / "state.json"
            log_path.write_text("very long initial line 1\nvery long initial line 2\n", encoding="utf-8")

            collector = LogFileCollector(log_path, state_path=state_path)
            self.assertEqual(len(collector.read_new_lines()), 2)

            # Truncate to smaller size (e.g. copytruncate)
            log_path.write_text("new1\n", encoding="utf-8")
            self.assertEqual(collector.read_new_lines(), ["new1"])

    def test_rotation_resets_offset(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = tmp / "auth.log"
            rotated_path = tmp / "auth.log.1"
            state_path = tmp / "state.json"
            log_path.write_text("old1\n", encoding="utf-8")

            collector = LogFileCollector(log_path, state_path=state_path)
            self.assertEqual(collector.read_new_lines(), ["old1"])

            # Simulate logrotate: rename old file and create a fresh file with new inode
            log_path.rename(rotated_path)
            log_path.write_text("rotated_fresh_line\n", encoding="utf-8")
            self.assertEqual(collector.read_new_lines(), ["rotated_fresh_line"])

    def test_follow_handles_incremental_and_partial_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            log_path = tmp / "live.log"
            state_path = tmp / "live.state.json"
            log_path.write_text("first\n", encoding="utf-8")

            collector = LogFileCollector(log_path, state_path=state_path, poll_interval=0.05)
            stop_event = threading.Event()
            collected: list[str] = []

            def writer() -> None:
                time.sleep(0.08)
                with log_path.open("a", encoding="utf-8") as handle:
                    handle.write("part")
                    handle.flush()
                time.sleep(0.08)
                with log_path.open("a", encoding="utf-8") as handle:
                    handle.write("ial_complete\n")
                    handle.flush()
                time.sleep(0.08)
                stop_event.set()

            thread = threading.Thread(target=writer, daemon=True)
            thread.start()
            for line in collector.follow(stop_event=stop_event):
                collected.append(line)
            thread.join(timeout=2.0)

            self.assertEqual(collected, ["first", "partial_complete"])


class TestMainPipeline(unittest.TestCase):
    def test_run_pipeline_on_sample_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"
            event_count, alerts = run_pipeline(
                log_path="sample_logs/failed_password.log",
                db_path=db_path,
                follow=False,
            )
        self.assertGreaterEqual(event_count, 5)
        self.assertGreaterEqual(len(alerts), 1)

    def test_cli_main_with_config_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cli_test.db"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "--config",
                        "config/detector.example.toml",
                        "--file",
                        "sample_logs/failed_password.log",
                        "--db",
                        str(db_path),
                    ]
                )
        self.assertEqual(rc, 0)
        output = buf.getvalue()
        self.assertIn("Processed", output)
        self.assertIn("[ALERT]", output)


if __name__ == "__main__":
    unittest.main()
