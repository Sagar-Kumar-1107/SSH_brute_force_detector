"""Comparison tests verifying parity between python_engine.parser and cpp_engine."""

import json
from pathlib import Path
import subprocess
import unittest

from python_engine.parser import parse_line

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_LOGS_DIR = REPO_ROOT / "sample_logs"
CPP_BINARY = REPO_ROOT / "cpp_engine" / "build" / "ssh_parser"


def _run_cpp_parser(raw_text: str, *, year: int = 2026) -> list[dict[str, object]]:
    """Run the compiled C++ ssh_parser binary on raw_text via stdin."""
    if not CPP_BINARY.exists():
        raise AssertionError(
            f"Compiled C++ binary not found at {CPP_BINARY}. "
            "Run cmake -S cpp_engine -B cpp_engine/build && cmake --build cpp_engine/build first."
        )

    proc = subprocess.run(
        [str(CPP_BINARY), "--year", str(year)],
        input=raw_text,
        text=True,
        capture_output=True,
        check=True,
    )
    return [json.loads(line) for line in proc.stdout.splitlines()]


class TestCppComparison(unittest.TestCase):
    """Verify identical normalized output between Python and C++ parsers."""

    def test_all_sample_log_files_match(self) -> None:
        log_files = sorted(SAMPLE_LOGS_DIR.glob("*.log"))
        self.assertGreater(len(log_files), 0, "Expected at least one .log file in sample_logs/")

        for log_file in log_files:
            with self.subTest(log_file=log_file.name):
                raw_text = log_file.read_text(encoding="utf-8")
                py_events = [
                    parse_line(line, default_year=2026).to_dict()
                    for line in raw_text.splitlines()
                ]
                cpp_events = _run_cpp_parser(raw_text, year=2026)

                self.assertEqual(len(cpp_events), len(py_events))
                for idx, (py_ev, cpp_ev) in enumerate(zip(py_events, cpp_events), start=1):
                    self.assertEqual(
                        cpp_ev,
                        py_ev,
                        msg=f"Mismatch in {log_file.name} at line {idx}",
                    )

    def test_edge_cases_and_json_escaping_match(self) -> None:
        lines = [
            "2026-12-03T10:20:00.123Z server01 sshd[10]: Accepted publickey for alice from 2001:0db8:0000:0000:0000:0000:0000:0001 port 50000 ssh2",
            "2026-12-03T10:20:05+0530 server01 sshd[11]: Failed password for root from 198.51.100.77 port 44444 ssh2",
            "Dec  3 10:20:10 server01 sshd[12]: Failed password for invalid user admin from 999.999.999.999 port 12345 ssh2",
            "   ",
            'malformed "quoted" \\ backslash\tline',
        ]
        raw_text = "\n".join(lines) + "\n"
        py_events = [parse_line(line, default_year=2026).to_dict() for line in lines]
        cpp_events = _run_cpp_parser(raw_text, year=2026)
        self.assertEqual(cpp_events, py_events)


if __name__ == "__main__":
    unittest.main()
