"""Unit tests for python_engine.detector."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

from python_engine.detector import RollingWindowDetector
from python_engine.parser import NormalizedEvent, parse_line

SAMPLE_LOGS_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


def _make_event(
    ts: datetime,
    *,
    source_ip: str | None = "192.0.2.25",
    username: str | None = "testuser",
    event_type: str = "failed_password",
) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=ts.isoformat(),
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        raw_message=f"{event_type} from {source_ip}",
    )


class TestRollingWindowDetector(unittest.TestCase):
    """Test cases for rolling-window brute-force detection."""

    def setUp(self) -> None:
        self.base_time = datetime(2026, 12, 3, 10, 0, 0, tzinfo=timezone.utc)

    def test_below_threshold_no_alert(self) -> None:
        detector = RollingWindowDetector(max_failures=5, window_seconds=60)
        events = [
            _make_event(self.base_time + timedelta(seconds=i * 10))
            for i in range(4)
        ]
        alerts = detector.process_events(events)
        self.assertEqual(alerts, [])

    def test_threshold_reached_raises_alert(self) -> None:
        detector = RollingWindowDetector(max_failures=5, window_seconds=60)
        events = [
            _make_event(self.base_time + timedelta(seconds=i * 10))
            for i in range(5)
        ]
        alerts = detector.process_events(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].source_ip, "192.0.2.25")
        self.assertEqual(alerts[0].failure_count, 5)
        self.assertEqual(alerts[0].window_seconds, 60)
        self.assertEqual(alerts[0].severity, "medium")

    def test_outside_window_no_alert(self) -> None:
        detector = RollingWindowDetector(max_failures=5, window_seconds=60)
        # 5 failures spaced 25 seconds apart -> max 3 in any 60s window
        events = [
            _make_event(self.base_time + timedelta(seconds=i * 25))
            for i in range(5)
        ]
        alerts = detector.process_events(events)
        self.assertEqual(alerts, [])

    def test_multiple_separate_ips(self) -> None:
        detector = RollingWindowDetector(max_failures=5, window_seconds=60)
        events = []
        for i in range(3):
            events.append(_make_event(self.base_time + timedelta(seconds=i), source_ip="192.0.2.1"))
            events.append(_make_event(self.base_time + timedelta(seconds=i), source_ip="198.51.100.2"))
        self.assertEqual(detector.process_events(events), [])

        # Push both IPs to 5 failures
        for i in range(3, 5):
            events.append(_make_event(self.base_time + timedelta(seconds=i), source_ip="192.0.2.1"))
            events.append(_make_event(self.base_time + timedelta(seconds=i), source_ip="198.51.100.2"))

        detector2 = RollingWindowDetector(max_failures=5, window_seconds=60)
        alerts = detector2.process_events(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({a.source_ip for a in alerts}, {"192.0.2.1", "198.51.100.2"})

    def test_successful_login_after_failures_not_counted(self) -> None:
        detector = RollingWindowDetector(max_failures=5, window_seconds=60)
        events = [
            _make_event(self.base_time + timedelta(seconds=i * 5))
            for i in range(4)
        ]
        events.append(
            _make_event(
                self.base_time + timedelta(seconds=25),
                event_type="accepted_password",
            )
        )
        events.append(
            _make_event(
                self.base_time + timedelta(seconds=30),
                event_type="accepted_publickey",
            )
        )
        self.assertEqual(detector.process_events(events), [])

    def test_cooldown_prevents_duplicate_alert_spam(self) -> None:
        detector = RollingWindowDetector(
            max_failures=5, window_seconds=60, cooldown_seconds=300
        )
        # 8 rapid failures within 10s -> only 1 alert
        events = [
            _make_event(self.base_time + timedelta(seconds=i))
            for i in range(8)
        ]
        alerts = detector.process_events(events)
        self.assertEqual(len(alerts), 1)

        # Another burst 310s later (after cooldown) -> 2nd alert
        later = self.base_time + timedelta(seconds=310)
        later_events = [
            _make_event(later + timedelta(seconds=i))
            for i in range(5)
        ]
        later_alerts = detector.process_events(later_events)
        self.assertEqual(len(later_alerts), 1)

    def test_allowlist_ignores_trusted_ips(self) -> None:
        detector = RollingWindowDetector(
            max_failures=5,
            window_seconds=60,
            allowlist=["192.0.2.25", "2001:0db8::1"],
        )
        ipv4_events = [
            _make_event(self.base_time + timedelta(seconds=i), source_ip="192.0.2.25")
            for i in range(6)
        ]
        ipv6_events = [
            _make_event(self.base_time + timedelta(seconds=i), source_ip="2001:db8::1")
            for i in range(6)
        ]
        self.assertEqual(detector.process_events(ipv4_events + ipv6_events), [])

    def test_out_of_order_and_same_timestamps(self) -> None:
        detector = RollingWindowDetector(max_failures=5, window_seconds=60)
        offsets = [30, 10, 40, 10, 20]
        events = [
            _make_event(self.base_time + timedelta(seconds=offset))
            for offset in offsets
        ]
        alerts = detector.process_events(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].failure_count, 5)
        self.assertEqual(
            alerts[0].first_seen,
            (self.base_time + timedelta(seconds=10)).isoformat(),
        )
        self.assertEqual(
            alerts[0].last_seen,
            (self.base_time + timedelta(seconds=40)).isoformat(),
        )

    def test_invalid_user_counts_and_missing_ip_ignored(self) -> None:
        detector = RollingWindowDetector(max_failures=5, window_seconds=60)
        events = [
            _make_event(
                self.base_time + timedelta(seconds=i),
                event_type="invalid_user",
            )
            for i in range(5)
        ]
        # Missing IP event should be safely ignored
        events.insert(
            0,
            _make_event(self.base_time, source_ip=None, event_type="parse_error"),
        )
        alerts = detector.process_events(events)
        self.assertEqual(len(alerts), 1)

    def test_sample_logs_end_to_end(self) -> None:
        expected_alert_ips = {
            "failed_password.log": ["192.0.2.25"],
            "invalid_user.log": [],
            "successful_login.log": [],
            "mixed_edge_cases.log": [],
        }
        for filename, expected_ips in expected_alert_ips.items():
            detector = RollingWindowDetector(max_failures=5, window_seconds=60)
            lines = (SAMPLE_LOGS_DIR / filename).read_text(encoding="utf-8").splitlines()
            events = [parse_line(line, default_year=2026) for line in lines]
            alerts = detector.process_events(events)
            self.assertEqual(
                [a.source_ip for a in alerts],
                expected_ips,
                msg=f"Unexpected alerts for {filename}",
            )


if __name__ == "__main__":
    unittest.main()
