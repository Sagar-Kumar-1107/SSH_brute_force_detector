# Architecture Overview

## Data Flow

```text
+-----------------------+      +-----------------------+      +---------------------------+
|  SSH Log Source       |      |  Log Collector        |      |  Parser & Normalizer      |
|  - sample_logs/*.log  | ---> |  collector.py         | ---> |  python_engine/parser.py  |
|  - /var/log/auth.log  |      |  (static or --follow, |      |  or cpp_engine/ssh_parser |
|                       |      |   inode/offset state) |      |  -> NormalizedEvent JSON  |
+-----------------------+      +-----------------------+      +---------------------------+
                                                                            |
                                                                            v
+-----------------------+      +-----------------------+      +---------------------------+
|  Flask Dashboard      |      |  SQLite Persistence   |      |  Rolling-Window Detector  |
|  dashboard/app.py     | <--- |  database.py          | <--- |  detector.py              |
|  127.0.0.1:5000       |      |  events + alerts +    |      |  deque per source_ip      |
|  (read-only, escaped) |      |  idx_events_ip_time   |      |  cooldown + allowlist     |
+-----------------------+      +-----------------------+      +---------------------------+
```

## Component Responsibilities

- **`python_engine/collector.py` (`LogFileCollector`, `FileState`)**
  - Supports one-shot static reads (`read_static`) and live incremental tailing (`follow` / `read_new_lines`).
  - Persists `(inode, offset)` atomically so restarts resume without replaying duplicates, while log rotation (`st_ino` change) or truncation (`st_size < offset`) resets the offset cleanly.
- **`python_engine/parser.py` & `cpp_engine/` (`ssh_parser`)**
  - Extracts `timestamp`, `source_ip` (canonicalized IPv4/IPv6), `username`, `event_type` (`failed_password`, `invalid_user`, `accepted_password`, `accepted_publickey`, `other`, `parse_error`), and `raw_message`.
  - Both Python and C++17 implementations share the same normalized schema and are verified for parity.
- **`python_engine/detector.py` (`RollingWindowDetector`, `Alert`)**
  - Tracks qualifying failures (`failed_password`, `invalid_user`) per `source_ip` using `collections.deque`.
  - Triggers alerts when failures reach `max_failures` (default `5`) within `window_seconds` (default `60`), with cooldown deduplication (`cooldown_seconds = 300`) and allowlist exclusions.
- **`python_engine/database.py` (`DetectorDatabase`)**
  - Stores normalized events (`events`) and triggered alerts (`alerts`) in SQLite (`data/detector.db` by default) with `idx_events_ip_time` and parameterized SQL queries only.
- **`python_engine/main.py`**
  - Loads TOML configuration (`tomllib`), parses CLI arguments (`--file`, `--follow`, `--db`, `--config`, `--state-file`, `--year`, `--json`), and orchestrates the full pipeline.
- **`dashboard/app.py`**
  - Read-only local Flask server (`127.0.0.1:5000`) serving summary metrics, recent alerts, top offending IPs, and filterable recent events with Jinja2 HTML escaping.
