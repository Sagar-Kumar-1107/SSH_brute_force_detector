"""Unit tests for python_engine.parser."""

from pathlib import Path
import unittest

from python_engine.parser import NormalizedEvent, parse_line

SAMPLE_LOGS_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


class TestParser(unittest.TestCase):
    """Test cases for SSH log line parsing and normalization."""

    def test_failed_password_ipv4(self) -> None:
        line = "Dec  3 10:15:01 lab-vm sshd[4102]: Failed password for testuser from 192.0.2.25 port 54321 ssh2"
        event = parse_line(line, default_year=2026)
        self.assertEqual(
            event,
            NormalizedEvent(
                timestamp="2026-12-03T10:15:01+00:00",
                source_ip="192.0.2.25",
                username="testuser",
                event_type="failed_password",
                raw_message=line,
            ),
        )

    def test_failed_password_invalid_user(self) -> None:
        line = "Dec  3 10:20:04 lab-vm sshd[4201]: Failed password for invalid user oracle from 192.0.2.50 port 49152 ssh2"
        event = parse_line(line, default_year=2026)
        self.assertEqual(event.event_type, "failed_password")
        self.assertEqual(event.username, "oracle")
        self.assertEqual(event.source_ip, "192.0.2.50")

    def test_invalid_user_patterns(self) -> None:
        line1 = "Dec  3 10:20:01 lab-vm sshd[4201]: Invalid user oracle from 192.0.2.50 port 49152"
        e1 = parse_line(line1, default_year=2026)
        self.assertEqual(e1.event_type, "invalid_user")
        self.assertEqual(e1.username, "oracle")
        self.assertEqual(e1.source_ip, "192.0.2.50")

        line2 = "Dec  3 10:20:22 lab-vm sshd[4207]: Connection closed by invalid user guest 198.51.100.77 port 38810 [preauth]"
        e2 = parse_line(line2, default_year=2026)
        self.assertEqual(e2.event_type, "invalid_user")
        self.assertEqual(e2.username, "guest")
        self.assertEqual(e2.source_ip, "198.51.100.77")

    def test_accepted_password_and_publickey(self) -> None:
        pw_line = "Dec  3 10:22:05 lab-vm sshd[4301]: Accepted password for testuser from 192.0.2.15 port 55100 ssh2"
        e_pw = parse_line(pw_line, default_year=2026)
        self.assertEqual(e_pw.event_type, "accepted_password")
        self.assertEqual(e_pw.username, "testuser")
        self.assertEqual(e_pw.source_ip, "192.0.2.15")

        pk_line = "Dec  3 10:22:18 lab-vm sshd[4304]: Accepted publickey for opsadmin from 198.51.100.20 port 55101 ssh2: ED25519 SHA256:AAAA"
        e_pk = parse_line(pk_line, default_year=2026)
        self.assertEqual(e_pk.event_type, "accepted_publickey")
        self.assertEqual(e_pk.username, "opsadmin")
        self.assertEqual(e_pk.source_ip, "198.51.100.20")

    def test_ipv6_parsing_and_normalization(self) -> None:
        line = "Dec  3 10:25:02 lab-vm sshd[4401]: Failed password for testuser from 2001:0db8:85a3:0000:0000:8a2e:0370:7334 port 56001 ssh2"
        event = parse_line(line, default_year=2026)
        self.assertEqual(event.event_type, "failed_password")
        self.assertEqual(event.source_ip, "2001:db8:85a3::8a2e:370:7334")
        self.assertEqual(event.username, "testuser")

    def test_iso8601_timestamp(self) -> None:
        line = "2026-12-03T10:15:30+05:30 lab-vm sshd[500]: Failed password for alice from 192.0.2.10 port 2222 ssh2"
        event = parse_line(line)
        self.assertEqual(event.timestamp, "2026-12-03T10:15:30+05:30")
        self.assertEqual(event.event_type, "failed_password")

    def test_malformed_and_edge_cases(self) -> None:
        cases = [
            "",
            "   ",
            "unrecognized random text without syslog header",
            "Feb 30 10:00:00 lab-vm sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2",
            "Dec  3 10:25:08 lab-vm sshd[4403]: Failed password for",
            "Dec  3 10:25:08 lab-vm sshd[4403]: Failed password for bob from 999.999.999.999 port 22 ssh2",
        ]
        for raw in cases:
            event = parse_line(raw, default_year=2026)
            self.assertEqual(event.event_type, "parse_error", msg=f"Failed on: {raw!r}")
            self.assertIsNone(event.source_ip)
            self.assertEqual(event.raw_message, raw)

    def test_other_sshd_and_non_sshd_lines(self) -> None:
        sshd_other = "Dec  3 10:25:00 lab-vm sshd[4400]: Server listening on 0.0.0.0 port 22."
        e1 = parse_line(sshd_other, default_year=2026)
        self.assertEqual(e1.event_type, "other")
        self.assertIsNone(e1.source_ip)

        non_sshd = "Dec  3 10:25:40 lab-vm systemd-logind[512]: New session 14 of user alice."
        e2 = parse_line(non_sshd, default_year=2026)
        self.assertEqual(e2.event_type, "other")
        self.assertIsNone(e2.source_ip)

    def test_sample_log_corpus(self) -> None:
        expected_counts = {
            "failed_password.log": {"failed_password": 14},
            "invalid_user.log": {"invalid_user": 5, "failed_password": 2},
            "successful_login.log": {"accepted_password": 2, "accepted_publickey": 2},
            "mixed_edge_cases.log": {
                "other": 3,
                "failed_password": 4,
                "invalid_user": 1,
                "parse_error": 1,
                "accepted_password": 1,
            },
        }
        for filename, expected in expected_counts.items():
            counts: dict[str, int] = {}
            lines = (SAMPLE_LOGS_DIR / filename).read_text(encoding="utf-8").splitlines()
            for line in lines:
                event = parse_line(line, default_year=2026)
                counts[event.event_type] = counts.get(event.event_type, 0) + 1
            self.assertEqual(counts, expected, msg=f"Mismatch in {filename}")


if __name__ == "__main__":
    unittest.main()
