# Build Plan

A logical, incremental build order for the SSH Brute-Force Detection System. Each phase produces a testable milestone before moving to the next.

---

## Phase 1 — Project Baseline & Repository Structure
**Goal:** Establish a clean repository layout, configuration template, ignore rules, and documentation baseline.
- Create directory structure (`config/`, `sample_logs/`, `python_engine/`, `cpp_engine/`, `dashboard/`, `tests/`, `docs/`, `data/`).
- Add `.gitignore` (exclude virtual environments, databases, build artifacts, and real logs).
- Add `README.md`, `requirements.txt`, and `config/detector.example.toml`.
- Initialize `python_engine/__init__.py` and `.gitkeep` placeholders.
- **Checkpoint:** Clean workspace ready for development and version control.

## Phase 2 — Lab Verification & Sample Log Corpus
**Goal:** Verify the Ubuntu/OpenSSH environment and build sanitized test fixtures.
- Verify `sshd` status and inspect real logs via `journalctl -u ssh` or `/var/log/auth.log`.
- Create sanitized sample logs in `sample_logs/` covering `failed_password`, `invalid_user`, `accepted_password`, `accepted_publickey`, and malformed/edge-case lines.
- Document supported log formats and normalized event schema (`timestamp`, `source_ip`, `username`, `event_type`, `raw_message`).
- **Checkpoint:** Reproducible, sanitized sample log corpus ready for parser development.

## Phase 3 — Python Parser & Normalizer
**Goal:** Convert raw SSH log lines into validated, normalized event records.
- Implement `python_engine/parser.py` using `re`, `datetime`, and `ipaddress`.
- Handle `failed_password`, `invalid_user`, `accepted_password`, `accepted_publickey`, `other`, and `parse_error`.
- Preserve `raw_message` on every record; never fabricate IPs or silently classify unrecognized lines as failures.
- Write unit tests in `tests/test_parser.py` covering valid, IPv6, missing-field, and malformed lines.
- **Checkpoint:** All parser unit tests pass against `sample_logs/`.

## Phase 4 — Rolling-Window Detection Engine
**Goal:** Detect repeated failures per source IP within a configurable sliding time window.
- Implement `python_engine/detector.py` mapping each `source_ip` to a `collections.deque` of failure timestamps.
- Support configurable `max_failures` (default `5`) and `window_seconds` (default `60`).
- Add alert de-duplication/cooldown so one continuous attack does not spam duplicate alerts per line, plus allow-list support.
- Write unit tests in `tests/test_detector.py` covering threshold boundaries, window expiration, multiple IPs, out-of-order timestamps, and successful logins.
- **Checkpoint:** Detector reliably raises alerts only when threshold rules are met.

## Phase 5 — C++ Parser Component & Comparison Tests
**Goal:** Implement the C++17 parser and verify parity with the Python baseline.
- Set up `cpp_engine/CMakeLists.txt`, `include/ssh_parser.hpp`, and `src/ssh_parser.cpp`.
- Define `SshEvent` struct and parse the documented sample formats from `stdin`, emitting normalized JSON to `stdout`.
- Add C++ unit tests in `cpp_engine/tests/` and a comparison script/test verifying Python and C++ outputs match on `sample_logs/`.
- **Checkpoint:** CMake build succeeds and Python/C++ parsers agree on the test corpus.

## Phase 6 — Log Collector & Pipeline Integration
**Goal:** Stream events safely from files or `journald` into the parser and detector.
- Implement `python_engine/collector.py` with incremental file reading, inode/offset tracking for log rotation, and optional `journalctl` streaming.
- Implement `python_engine/main.py` to wire `collector -> parser -> detector` with structured `logging` and graceful error handling.
- Run with least-privilege permissions (no full-app `root` requirement).
- **Checkpoint:** New SSH events from sample replay or local VM logs flow end-to-end into detector alerts.

## Phase 7 — SQLite Persistence Layer
**Goal:** Persist normalized events and alerts across application restarts.
- Implement `python_engine/database.py` with the `events` and `alerts` tables and `idx_events_ip_time` index.
- Use parameterized SQL queries exclusively; handle duplicate/restart checkpoints cleanly.
- Write tests in `tests/test_database.py` verifying schema creation, inserts, alert updates, and queries.
- **Checkpoint:** Events and alerts survive restarts and can be queried efficiently.

## Phase 8 — Local Flask Dashboard
**Goal:** Provide a read-only local web UI for inspecting events, alerts, and top source IPs.
- Implement `dashboard/app.py` bound to `127.0.0.1` only, querying SQLite read-only.
- Add HTML templates in `dashboard/templates/` and styles in `dashboard/static/` with automatic Jinja2 escaping.
- Display summary metrics, recent events, open alerts, top source IPs, and filters (time, IP, username, event type) with pagination.
- **Checkpoint:** Local browser displays live events and alerts from SQLite.

## Phase 9 — End-to-End Integration & Security Testing
**Goal:** Validate the complete pipeline against the test plan and security requirements.
- Execute all scenarios in the testing plan (replay, live VM failed logins, benign failures, malformed lines, large-file throughput).
- Verify security controls (input validation, parameterized SQL, HTML escaping, file permissions, no secrets committed).
- Document actual test results, limitations, and false-positive findings in `docs/TEST_PLAN.md` and `docs/SECURITY_NOTES.md`.
- **Checkpoint:** Demonstrable MVP from SSH log event to persisted alert and dashboard view.

## Phase 10 — Optional Defensive Response
**Goal:** Explore safe, operator-approved response mechanisms after detection is proven reliable.
- Study Fail2Ban SSH jail configuration (`maxretry`, `findtime`, `bantime`) using local overrides.
- Design an optional manual-review workflow with an allow-list and documented administrative recovery steps.
- Test strictly in a disposable VM and verify unban procedures.
- **Checkpoint:** Safe, recoverable response documented without risking lockout.
