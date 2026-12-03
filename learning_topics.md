# Learning Topics

Core concepts, Linux tools, and libraries needed to understand and build the SSH Brute-Force Detection System.

## Linux & System Administration
- **Filesystem & Permissions**: Navigating directories and managing read/write permissions (`chmod`, `chown`) for least-privilege log access.
- **Users & Groups**: Understanding system accounts and group memberships (such as `adm` or `systemd-journal`) required to read logs without `root`.
- **Processes & `systemd`**: Managing background services and checking daemon status using `systemctl`.
- **`journalctl` & `/var/log/auth.log`**: Inspecting OpenSSH authentication logs via the systemd journal or traditional syslog files.
- **Shell Utilities**: Filtering and streaming log output using pipes, redirection, `grep`, `tail`, and `less`.
- **Package Management (`apt`)**: Installing and updating system dependencies (`openssh-server`, `python3`, `g++`, `cmake`, `sqlite3`, `git`).

## Networking & Security Concepts
- **TCP/IP & Ports**: Understanding IPv4/IPv6 addressing, source/destination IPs, and SSH port 22.
- **SSH Client/Server Model (`sshd`)**: How OpenSSH handles remote connections and logs authentication attempts.
- **Password vs. Public-Key Authentication**: Distinguishing authentication methods and their corresponding log signatures.
- **Brute Force vs. Password Spraying**: Differentiating high-volume guesses against one account from low-rate guesses across many accounts.
- **IDS vs. IPS**: Understanding passive detection/alerting (IDS) versus active traffic/IP blocking (IPS).
- **False Positives & Allow-Listing**: Recognizing benign failures (e.g., mistyped passwords, shared NAT) and excluding trusted IPs.
- **Alert Cooldown & Deduplication**: Suppressing repeated alerts for the same IP within a cooldown window during an ongoing attack.
- **Out-of-Order Event Handling**: Maintaining sorted sliding-window state when log timestamps arrive slightly out of chronological sequence.
- **Untrusted Input Handling**: Treating log lines as untrusted data to prevent SQL injection, XSS, and parser crashes.
- **BSD Syslog vs. ISO-8601 Timestamps**: Understanding traditional `auth.log` timestamps (`Mmm DD HH:MM:SS`, lacking year/timezone) versus ISO-8601 timestamps.
- **OpenSSH Auth Log Signatures**: Recognizing `sshd[PID]` message patterns for `Failed password`, `Invalid user`, `Accepted password`, and `Accepted publickey`.
- **Sanitized Test IPs (RFC 5737 / RFC 3849)**: Using reserved documentation IPv4 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and IPv6 (`2001:db8::/32`) ranges in sample logs.

## Python & Libraries
- **Core Python & Virtual Environments (`venv`)**: Structuring modules, functions, type hints, exceptions, and isolated environments.
- **`re` (Regular Expressions)**: Extracting timestamps, usernames, and source IPs from unstructured SSH log lines.
- **`datetime`**: Parsing log timestamps, handling timezones, and comparing events within rolling time windows.
- **`ipaddress`**: Validating and normalizing IPv4 and IPv6 addresses safely.
- **`collections.deque` & `dict`**: Maintaining per-IP timestamp queues for $O(1)$ amortized sliding-window counting.
- **`tomllib` / Configuration Parsing**: Loading threshold and file-path settings from TOML configuration files.
- **File I/O & `subprocess`**: Incrementally tailing log files (handling rotation) or reading output from `journalctl` / C++ binaries.
- **Inode & Byte-Offset Tailing**: Tracking `st_ino` and byte offsets atomically so restarts, log rotation, and `copytruncate` do not replay duplicates.
- **`logging`**: Recording structured application diagnostics and collector errors without crashing.
- **`sqlite3`**: Creating tables/indexes and executing parameterized SQL queries to persist events and alerts.
- **`unittest` / `pytest`**: Writing automated unit and integration tests for parsers, detectors, and database layers.

## C++ & Build Tools
- **C++17 Fundamentals**: Using structs, references, `const` correctness, `std::optional`, and header/source file separation.
- **STL Containers & `<regex>`**: Using `std::string`, `std::vector`, `std::unordered_map`, `std::deque`, and `std::regex` for parsing and counting.
- **POSIX IP Validation (`inet_pton` / `inet_ntop`)**: Validating and canonicalizing IPv4 and IPv6 strings via `<arpa/inet.h>`.
- **Standard I/O & NDJSON Output**: Reading log lines from `stdin`, escaping control/quote characters, and emitting newline-delimited JSON to `stdout`.
- **CMake, `g++` & `ctest`**: Configuring static libraries and executables, enabling compiler warnings, and running registered C++ unit tests.

## Database & Web Dashboard
- **SQL & SQLite**: Designing relational schemas (`events`, `alerts`), creating indexes, and writing parameterized queries.
- **Flask**: Building a local-only Python web server with routes, query parameter filtering, and `app.test_client()` smoke tests.
- **HTML, CSS & Template Escaping**: Rendering tables and summaries safely in Jinja2 templates with automatic HTML escaping.

## Optional Defensive Response
- **Fail2Ban**: Using `maxretry`, `findtime`, and `bantime` in local SSH jails for maintained, recoverable IP banning.
- **Host Firewalls (`ufw` / `nftables`)**: Understanding safe manual-review blocking and administrative recovery procedures.
