# Test Plan & Verification Summary

## Test Suites

| Suite | File / Target | Scope Covered |
| --- | --- | --- |
| Python Parser Unit Tests | `tests/test_parser.py` | Valid/invalid SSH lines, IPv4/IPv6 canonicalization, ISO-8601 & syslog timestamps, malformed lines, sample corpus |
| Rolling-Window Detector Tests | `tests/test_detector.py` | Below/at threshold, outside window, cooldown deduplication, allowlist, out-of-order timestamps, `sample_logs/` end-to-end |
| C++17 Parser Unit Tests | `cpp_engine/tests/test_ssh_parser.cpp` (`ctest`) | C++ `parse_line`, IPv4/IPv6 validation, JSON escaping |
| Python vs. C++ Parity Tests | `tests/test_cpp_comparison.py` | Feeds all `sample_logs/*.log` and edge cases into both `python_engine/parser.py` and `cpp_engine/build/ssh_parser`, asserting identical normalized fields |
| Collector & CLI Tests | `tests/test_collector.py` | Static reads, offset/inode persistence across restarts, rotation/truncation reset, incremental/partial live tailing, `main.py` CLI |
| SQLite Persistence Tests | `tests/test_database.py` | `events` & `alerts` schema, `idx_events_ip_time`, persistence across restarts, parameterized SQL injection resistance |
| Dashboard Smoke Tests | `tests/test_dashboard.py` | Flask routes `/`, `/api/summary`, `/health`, query filtering, Jinja2 XSS escaping |
| E2E Integration & Benchmark | `tests/test_integration.py` | Full `sample_logs/*.log` -> SQLite -> Flask pipeline, benign traffic false-positive check, 1,200-line throughput benchmark |

## How to Run All Tests

```bash
# Python unit, parity, database, dashboard, and integration tests
.venv/bin/python -m unittest discover -v tests

# C++17 unit tests
ctest --test-dir cpp_engine/build --output-on-failure
```

## Observed Results (Phases 3–9)

- **C++17 Suite (`ctest`):** `1/1 Test #1: SshParserUnitTests ............... Passed`
- **Integration & Benchmark (`tests/test_integration.py`):** 3 tests passed in `0.298s` (including 1,200-line ingestion, detection, and SQLite persistence).
- **Full Python Suite (`.venv/bin/python -m unittest discover -v tests`):** Verified after all code changes (35 tests total after adding `test_integration.py`).
