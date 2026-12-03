# SSH Brute-Force Detection System

## Project specification, architecture, learning roadmap, and reference guide

**Project type:** Defensive cybersecurity / mini Intrusion Detection
System (IDS)\
**Primary language:** Python\
**Systems component:** C++\
**Target environment:** Ubuntu Linux VM, OpenSSH server\
**Difficulty:** Beginner-to-intermediate, built incrementally\
**Status:** Learning project specification --- implementation is
intentionally left as staged exercises

------------------------------------------------------------------------

## 1. Project overview

### 1.1 Problem

Secure Shell (SSH) is commonly used to administer Linux servers
remotely. An attacker may repeatedly attempt authentication with guessed
usernames and passwords. This is known as an SSH password brute-force
attack.

The server records authentication events. This project reads those
records, extracts useful fields, groups failed attempts by source IP,
and detects suspicious patterns such as many failures within a short
time window.

### 1.2 Goal

Build a small defensive monitoring system that:

1.  Reads SSH authentication events from an Ubuntu machine.
2.  Parses failed and successful authentication events.
3.  Extracts timestamp, source IP, username, and event type where
    available.
4.  Counts failures per IP over a configurable rolling time window.
5.  Raises an alert when a configurable detection rule is met.
6.  Stores normalized events and alerts in SQLite.
7.  Presents recent activity and alert summaries in a local dashboard.
8.  Optionally integrates with a host firewall or Fail2Ban after the
    detection system is tested.

### 1.3 What this project is not

-   It is not a password-cracking tool.
-   It does not attempt logins against third-party systems.
-   It does not prove that every IP with failed logins is malicious.
-   It is not a replacement for a properly configured firewall, MFA,
    key-based SSH authentication, patching, or a production SIEM.

Use only systems and networks you own or have explicit permission to
test.

------------------------------------------------------------------------

## 2. Learning outcomes

By completing the project, you should be able to explain and
demonstrate:

-   Linux services, processes, permissions, and systemd.
-   SSH authentication and server-side authentication logs.
-   Log parsing, regular expressions, timestamps, and event
    normalization.
-   Sliding time windows, hash maps, queues/deques, and threshold-based
    detection.
-   Python modules, virtual environments, testing, and logging.
-   C++ compilation, headers, source files, STL containers, and CMake.
-   Python/C++ process integration and structured JSON input/output.
-   SQL tables, indexes, inserts, and queries using SQLite.
-   Basic web application development with Flask.
-   Safe testing, false positives, limitations, and defensive response.

------------------------------------------------------------------------

## 3. High-level architecture

``` text
                    OWNED / ISOLATED LAB
┌──────────────────────────────────────────────────────────┐
│                  Ubuntu SSH server                       │
│                                                          │
│  OpenSSH (sshd)                                           │
│       │                                                  │
│       ▼                                                  │
│  auth.log or systemd journal                              │
└───────┬──────────────────────────────────────────────────┘
        │ read-only log access
        ▼
┌───────────────────────────┐
│ Python log collector      │
│ - read new log entries    │
│ - handle file/journal     │
│ - preserve source event   │
└─────────────┬─────────────┘
              │ raw event / normalized event
              ▼
┌───────────────────────────┐
│ Parser and normalizer     │
│                           │
│ Python parser (baseline)  │
│ C++ parser (learning      │
│ component / comparison)   │
└─────────────┬─────────────┘
              │ normalized event
              ▼
┌───────────────────────────┐
│ Python detection engine   │
│ - group by source IP      │
│ - rolling time window     │
│ - threshold rules         │
│ - alert de-duplication    │
└─────────────┬─────────────┘
              │ events + alerts
              ▼
┌───────────────────────────┐
│ SQLite database           │
│ - events                  │
│ - alerts                  │
│ - configuration           │
└─────────────┬─────────────┘
              │ read-only queries
              ▼
┌───────────────────────────┐
│ Flask dashboard           │
│ - event table             │
│ - alert table             │
│ - top source IPs          │
│ - activity over time      │
└───────────────────────────┘

Optional later response:
Detection alert → operator review → manual block
or carefully controlled Fail2Ban/firewall integration.
```

### 3.1 Responsibility of each component

  -----------------------------------------------------------------------
  Component               Language/tool           Responsibility
  ----------------------- ----------------------- -----------------------
  SSH service             OpenSSH                 Produces authentication
                                                  events

  Log source              auth.log / journald     Stores operating-system
                                                  events

  Collector               Python                  Reads events safely and
                                                  incrementally

  Parser                  Python first, then C++  Converts raw lines to
                                                  structured events

  Detector                Python                  Applies rolling-window
                                                  detection rules

  C++ module              C++17 or later          Implements and tests
                                                  parsing/counting
                                                  component

  Storage                 SQLite                  Persists events and
                                                  alerts

  Dashboard               Flask + HTML/CSS        Displays results

  Optional response       Fail2Ban / firewall     Blocks only after
                                                  explicit configuration
                                                  and testing
  -----------------------------------------------------------------------

**Design note:** Do not build two competing detection engines at the
beginning. First implement a correct Python end-to-end baseline. Then
implement a clearly defined C++ component (for example, parsing a log
line into a structured event) and compare its output with Python. This
makes the C++ work meaningful and keeps the architecture understandable.

------------------------------------------------------------------------

## 4. Scope and feature priorities

### Minimum viable product (MVP)

-   [ ] Read a sample SSH log file.
-   [ ] Parse failed-password and invalid-user events.
-   [ ] Extract source IP and username when present.
-   [ ] Count failures by IP in a rolling time window.
-   [ ] Print one alert when a threshold is crossed.
-   [ ] Unit-test parser and detector using sample logs.

### Version 2

-   [ ] Read live events from the Ubuntu log source.
-   [ ] Handle log rotation or journal access.
-   [ ] Store events and alerts in SQLite.
-   [ ] Add alert de-duplication and configurable thresholds.
-   [ ] Record successful logins as separate event types.
-   [ ] Add structured application logging.

### Version 3

-   [ ] Build a Flask dashboard.
-   [ ] Show recent events, alerts, and counts by source IP.
-   [ ] Add filters by time, IP, username, and event type.
-   [ ] Add charts only after the underlying event data is reliable.

### Optional advanced features

-   [ ] IPv6 parsing and tests.
-   [ ] Detect distributed low-rate attempts across multiple IPs.
-   [ ] Detect password spraying patterns (many usernames, few attempts
    each).
-   [ ] Add alert severity and allow-list configuration.
-   [ ] Add email or desktop notifications.
-   [ ] Add manual-review workflow for firewall blocking.
-   [ ] Add containerized deployment only after the local version works.

------------------------------------------------------------------------

## 5. Detection logic

### 5.1 Normalized event model

Aim to convert each raw log record into a consistent structure:

``` json
{
  "timestamp": "2026-12-03T10:15:30+05:30",
  "source_ip": "192.0.2.25",
  "username": "testuser",
  "event_type": "failed_password",
  "raw_message": "Failed password for testuser from 192.0.2.25 port 54321 ssh2"
}
```

This is an illustrative schema. Real log formats vary by distribution,
OpenSSH version, authentication method, and logging backend. Preserve
the raw message so parsing mistakes can be investigated.

Possible event types:

-   `failed_password`
-   `invalid_user`
-   `accepted_password`
-   `accepted_publickey`
-   `other`
-   `parse_error`

Do not assume every authentication failure has exactly the same text
format.

### 5.2 Rolling-window rule

For an initial lab rule, configure:

-   `max_failures = 5`
-   `window_seconds = 60`

Meaning: alert when a source IP has **more than or equal to five**
qualifying failures in the previous 60 seconds. You may choose a
different threshold; document why.

Conceptual algorithm:

``` text
for each event:
    if event is a qualifying failure and has a source IP:
        append event timestamp to that IP's queue

        remove timestamps older than the rolling window

        if queue length >= threshold:
            create or update an alert
```

A dictionary/hash map maps each IP to a queue/deque of timestamps.

Expected complexity: each timestamp is appended once and removed once,
so the rolling-window maintenance is amortized O(1) per event (excluding
map and parsing overhead).

### 5.3 Important edge cases

Test these deliberately:

-   Events arrive out of timestamp order.
-   Several events have the same timestamp.
-   A log line has no source IP.
-   IPv6 address appears.
-   The same IP attacks multiple usernames.
-   A successful login occurs after failures.
-   A single IP crosses the threshold repeatedly.
-   The log file rotates or the collector restarts.
-   The same event is read twice.
-   The server clock or timezone changes.

### 5.4 Detection is not certainty

A high number of failures is a signal, not proof of an attack. Shared
NAT gateways, legitimate users mistyping passwords, vulnerability
scanners, and automated management systems can produce repeated
failures. Include allow-lists, alert review, and false-positive tests.
Do not automatically block addresses in the MVP.

------------------------------------------------------------------------

## 6. Database design

Use SQLite initially because it is simple, local, and supported by
Python's standard library.

Suggested schema:

``` sql
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    event_type TEXT NOT NULL,
    raw_message TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_events_ip_time
ON events(source_ip, event_time);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    failure_count INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

Potential future tables: `allowlist`, `detector_config`, and
`response_actions`.

Use parameterized SQL queries. Never build SQL by concatenating
untrusted log content.

------------------------------------------------------------------------

## 7. Suggested repository layout

Start small; add files as each phase requires them.

``` text
ssh-brute-force-detection/
├── README.md
├── docs/
│   ├── ARCHITECTURE.md
│   ├── TEST_PLAN.md
│   └── SECURITY_NOTES.md
├── config/
│   └── detector.example.toml
├── sample_logs/
│   ├── failed_password.log
│   ├── invalid_user.log
│   └── successful_login.log
├── python_engine/
│   ├── __init__.py
│   ├── collector.py
│   ├── parser.py
│   ├── detector.py
│   ├── database.py
│   └── main.py
├── cpp_engine/
│   ├── CMakeLists.txt
│   ├── include/
│   │   └── ssh_parser.hpp
│   ├── src/
│   │   └── ssh_parser.cpp
│   └── tests/
├── dashboard/
│   ├── app.py
│   ├── templates/
│   └── static/
├── tests/
│   ├── test_parser.py
│   ├── test_detector.py
│   └── test_database.py
├── data/
│   └── .gitkeep
├── requirements.txt
└── .gitignore
```

Do not commit real server logs, private IP inventories, credentials, SSH
keys, database files containing sensitive data, or secrets. Commit
sanitized sample logs only.

------------------------------------------------------------------------

## 8. Development roadmap and learning checklist

Follow this sequence. Do not jump to the dashboard before the detector
works.

### Phase 0 --- Prepare your lab

**Learn:** Virtual machines, Ubuntu terminal, package management, basic
networking.

Tasks: - \[ \] Install VirtualBox (or use an existing Linux machine). -
\[ \] Install Ubuntu in a VM. - \[ \] Use an isolated host-only/private
virtual network for the lab. - \[ \] Take a VM snapshot before changing
SSH settings. - \[ \] Update packages. - \[ \] Install Git, Python 3, a
C++ compiler, CMake, and SQLite.

Useful commands:

``` bash
sudo apt update
sudo apt upgrade
sudo apt install openssh-server python3 python3-venv g++ cmake sqlite3 git
```

**Checkpoint:** You can use the terminal, identify your OS version, and
run `python3 --version`, `g++ --version`, and `cmake --version`.

### Phase 1 --- Understand SSH

**Learn:** Client/server model, SSH, `sshd`, authentication, ports,
systemd.

Tasks: - \[ \] Read Ubuntu's OpenSSH server guide. - \[ \] Check
`sudo systemctl status ssh`. - \[ \] Understand
`/etc/ssh/sshd_config`. - \[ \] Learn the difference between password
and public-key authentication. - \[ \] Find the server's SSH logs.

Useful commands:

``` bash
sudo systemctl status ssh
sudo journalctl -u ssh --since "10 minutes ago"
sudo journalctl -fu ssh
```

On Ubuntu, `/var/log/auth.log` may also be available:

``` bash
sudo tail -f /var/log/auth.log
```

The log location depends on the OS and logging configuration. If
`auth.log` does not exist, use the journal. Do not assume one source
works on every Linux distribution.

**Checkpoint:** You can explain what `sshd` does and locate
authentication events on your VM.

### Phase 2 --- Study log formats and build sample data

**Learn:** Timestamps, regular expressions, IPv4/IPv6, parsing,
malformed input.

Tasks: - \[ \] Collect a few authentication events from your own lab. -
\[ \] Create sanitized sample log files. - \[ \] Identify fields in
failed and successful events. - \[ \] Write down which formats your
parser supports. - \[ \] Add test cases for missing or malformed fields.

**Checkpoint:** Given a sample line, you can explain which fields should
be extracted and which may be unavailable.

### Phase 3 --- Build the Python parser

**Learn:** Functions, modules, `re`, `datetime`, exceptions, type hints,
unit tests.

Tasks: - \[ \] Write `parse_line(line)`. - \[ \] Return a structured
event or a clear parse failure. - \[ \] Preserve the original raw
line. - \[ \] Test supported log variants. - \[ \] Avoid silently
treating unrecognized records as failed logins.

**Checkpoint:** Automated parser tests pass for valid, invalid, and
edge-case lines.

### Phase 4 --- Build the C++ parser

**Learn:** C++ strings, structs, references, STL, headers, compilation,
CMake.

Tasks: - \[ \] Define an `SshEvent` struct. - \[ \] Implement a parser
for the same documented sample formats. - \[ \] Write a small executable
that reads lines from standard input. - \[ \] Emit normalized JSON or a
clearly documented output format. - \[ \] Compare C++ output with Python
output using the same test corpus. - \[ \] Build and run tests using
CMake.

**Checkpoint:** Both parsers agree on supported test cases. Document any
differences.

### Phase 5 --- Implement the detection algorithm in Python

**Learn:** Dictionaries, `collections.deque`, timestamps, sliding
windows, algorithmic complexity.

Tasks: - \[ \] Group failure timestamps by source IP. - \[ \] Remove
timestamps outside the configured time window. - \[ \] Trigger an alert
at the configured threshold. - \[ \] Prevent one continuous attack from
creating an alert for every incoming line. - \[ \] Add tests for
boundary conditions and multiple IPs. - \[ \] Document the rule and its
limitations.

**Checkpoint:** A test sequence produces the expected alerts and does
not alert below the threshold.

### Phase 6 --- Connect the collector to the detector

**Learn:** File reading, streaming, journal access, permissions, process
lifecycle, duplicate events.

Tasks: - \[ \] Start with a sample file. - \[ \] Add incremental file
reading. - \[ \] Consider log rotation and restart behavior. - \[ \] Add
journald support if needed. - \[ \] Run with the least privilege
practical; avoid running the whole dashboard as root. - \[ \] Record
collector errors without crashing silently.

**Checkpoint:** New events from your own test server reach the parser
and detector.

### Phase 7 --- Persist events and alerts

**Learn:** SQL, tables, indexes, transactions, Python `sqlite3`.

Tasks: - \[ \] Create the schema in Section 6. - \[ \] Store normalized
events. - \[ \] Store alerts and their status. - \[ \] Add indexes for
IP and time queries. - \[ \] Use parameterized SQL. - \[ \] Test
database creation and retrieval.

**Checkpoint:** Restarting the application does not erase the event
history.

### Phase 8 --- Build the dashboard

**Learn:** Flask routes, templates, HTML, CSS, HTTP, input validation.

Tasks: - \[ \] Create a local-only Flask application. - \[ \] Show total
events and open alerts. - \[ \] Display recent authentication events. -
\[ \] Display alert source IP, count, time window, and severity. - \[ \]
Add filters and pagination. - \[ \] Keep the dashboard read-only
initially. - \[ \] Do not expose it to the public internet.

**Checkpoint:** You can view test events and alerts in a browser on your
lab machine.

### Phase 9 --- Test the complete system

**Learn:** Integration tests, reproducible experiments, false positives,
reliability.

Tasks: - \[ \] Replay sanitized sample logs. - \[ \] Generate a few
failed logins against your own isolated VM using a test account. - \[ \]
Confirm the log collector sees the events. - \[ \] Confirm the detector
raises the expected alert. - \[ \] Confirm the database stores the
records. - \[ \] Confirm the dashboard displays them. - \[ \] Test
benign failures and malformed log lines. - \[ \] Measure event
processing time for a large sample file.

**Checkpoint:** You can demonstrate the entire pipeline from SSH event
to dashboard alert.

### Phase 10 --- Optional defensive response

Do this only after detection is reliable.

-   [ ] Learn Fail2Ban and its SSH jail.
-   [ ] Understand `maxretry`, `findtime`, and `bantime`.
-   [ ] Prefer Fail2Ban for a standard, maintained blocking mechanism.
-   [ ] If integrating your own response, require explicit operator
    approval first.
-   [ ] Keep a safe allow-list and recovery path.
-   [ ] Never risk blocking your only administrative connection.
-   [ ] Test in a disposable VM and verify unban/recovery steps.

**Checkpoint:** You can explain the difference between detection and
response, and demonstrate a safe recovery procedure.

------------------------------------------------------------------------

## 9. Testing plan

Use synthetic fixtures and your own isolated VM. Avoid testing against
public IP addresses or systems you do not control.

  -----------------------------------------------------------------------
  Test                    Input                   Expected result
  ----------------------- ----------------------- -----------------------
  One failure             One failed event from   Event recorded; no
                          IP A                    threshold alert

  Below threshold         Four failures in 60     No alert if threshold
                          seconds                 is five

  Threshold reached       Five failures in 60     Alert for IP A
                          seconds                 

  Outside window          Five failures spread    No alert if fewer than
                          beyond 60 seconds       five remain in the
                                                  window

  Two source IPs          Three failures from A,  Counts remain separate
                          three from B            

  Invalid log line        Unrecognized text       Parse error/ignored
                                                  record; no fabricated
                                                  IP

  Successful login        Accepted login event    Recorded as success,
                                                  not counted as failure

  IPv6 event              Valid IPv6 source       Parsed if IPv6 support
                                                  is implemented

  Duplicate event         Same record read twice  Duplicate handling
                                                  follows documented
                                                  policy

  Restart                 Restart collector       No silent loss or
                                                  unintended replay,
                                                  according to checkpoint
                                                  design
  -----------------------------------------------------------------------

Document actual test results, not just expected results.

------------------------------------------------------------------------

## 10. Security and reliability requirements

-   Run the lab on a private/isolated network.
-   Do not expose SSH or the dashboard publicly for this project.
-   Do not store passwords or private keys.
-   Treat log content as untrusted input.
-   Validate IP addresses with a standard IP-address library.
-   Use parameterized SQL statements.
-   Escape data when rendering it in HTML.
-   Restrict access to logs and the SQLite database.
-   Do not run the Flask development server as a public production
    service.
-   Avoid running all application components as root.
-   Do not automatically block IPs in the first version.
-   Keep a documented recovery method before testing firewall rules.
-   Sanitize logs before sharing them; logs can reveal usernames, IP
    addresses, hostnames, and other operational details.

------------------------------------------------------------------------

## 11. Suggested weekly schedule

This is a flexible suggested schedule, not a deadline.

  Week   Focus                                      Deliverable
  ------ ------------------------------------------ --------------------------------
  1      Ubuntu, SSH, Linux logs                    Working isolated lab
  2      Log formats and Python basics              Sample corpus + Python parser
  3      C++ and CMake                              C++ parser + comparison tests
  4      Detection algorithm                        Tested rolling-window detector
  5      Live collector                             Events collected from SSH logs
  6      SQLite                                     Persistent events and alerts
  7      Flask dashboard                            Local monitoring UI
  8      Integration and security testing           Demonstrable MVP
  9+     Optional response and advanced detection   Extended project

------------------------------------------------------------------------

## 12. What to learn alongside the project

### Linux

-   Filesystem navigation and permissions
-   Users and groups
-   Processes and services
-   `systemctl` and `journalctl`
-   Pipes, redirection, `grep`, `tail`, `less`
-   Basic TCP/IP and ports

### Python

-   Functions, classes, dictionaries, lists
-   `re`, `datetime`, `ipaddress`
-   `collections.deque`
-   File handling and exceptions
-   `logging`, `sqlite3`, `subprocess`
-   `unittest` or `pytest`
-   Flask basics

### C++

-   Structs and classes
-   `std::string`, `std::vector`, `std::unordered_map`
-   `std::deque`
-   References and const correctness
-   Header/source separation
-   Compilation and linking
-   CMake and unit testing
-   Reading from standard input and writing structured output

### Networking and security

-   TCP/IP and ports
-   SSH client/server model
-   Password vs public-key authentication
-   Authentication logs
-   Brute force vs password spraying
-   IDS vs IPS
-   False positives and rate limiting

------------------------------------------------------------------------

## 13. Recommended references and resources

Prefer official documentation. Read only the section relevant to the
phase you are working on; you do not need to read every page before
starting.

### Linux and SSH

1.  [Ubuntu Server ---
    OpenSSH](https://ubuntu.com/server/docs/service-openssh/)\
    Installation, configuration, SSH keys, and service management.

2.  [Ubuntu Server --- OpenSSH security
    guide](https://ubuntu.com/server/docs/how-to/security/openssh-server/)\
    SSH security configuration and authentication options.

3.  [systemd journalctl
    manual](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)\
    Learn how to inspect service logs.

4.  [OpenSSH manual pages](https://www.openssh.com/manual.html)\
    Reference for SSH client and server configuration.

### Python

5.  [The Python Tutorial](https://docs.python.org/3/tutorial/)\
    Language fundamentals.

6.  [Python `re`
    documentation](https://docs.python.org/3/library/re.html)\
    Regular expressions for parsing log lines.

7.  [Python `datetime`
    documentation](https://docs.python.org/3/library/datetime.html)\
    Timestamps and time-window handling.

8.  [Python `ipaddress`
    documentation](https://docs.python.org/3/library/ipaddress.html)\
    Validate IPv4 and IPv6 addresses.

9.  [Python Logging
    HOWTO](https://docs.python.org/3/howto/logging.html)\
    Add useful logs to your own application.

10. [Python `sqlite3`
    documentation](https://docs.python.org/3/library/sqlite3.html)\
    Store and query event records.

11. [Python `unittest`
    documentation](https://docs.python.org/3/library/unittest.html)\
    Test parsers and detection rules.

### C++ and build tools

12. [LearnCpp](https://www.learncpp.com/)\
    Beginner-friendly C++ lessons.

13. [cppreference --- C++
    containers](https://en.cppreference.com/w/cpp/container.html)\
    Reference for maps, vectors, queues, and deques.

14. [Official CMake
    tutorial](https://cmake.org/cmake/help/latest/guide/tutorial/)\
    Build and organize the C++ parser.

### Database and dashboard

15. [SQLite documentation](https://www.sqlite.org/docs.html)\
    SQL and database concepts.

16. [Flask official
    tutorial](https://flask.palletsprojects.com/en/stable/tutorial/)\
    Build the local dashboard.

17. [Flask --- SQLite
    pattern](https://flask.palletsprojects.com/en/stable/tutorial/database/)\
    Connect Flask to SQLite.

### Defensive security

18. [Fail2Ban project](https://github.com/fail2ban/fail2ban)\
    Understand an established tool for responding to repeated
    authentication failures.

19. [Fail2Ban configuration
    example](https://github.com/fail2ban/fail2ban/blob/master/config/jail.conf)\
    Study SSH jail settings such as `maxretry`, `findtime`, and
    `bantime`. Use a local override rather than editing the packaged
    default file.

20. [MITRE ATT&CK --- Brute Force
    (T1110)](https://attack.mitre.org/techniques/T1110/)\
    Understand how brute-force behavior is categorized in a security
    framework.

------------------------------------------------------------------------

## 14. Final project deliverables

At the end, aim to have:

-   [ ] A Git repository with a clear README.
-   [ ] Architecture diagram and setup instructions.
-   [ ] Sanitized sample SSH logs.
-   [ ] Python parser and detector.
-   [ ] C++ parser with tests.
-   [ ] Python/C++ comparison tests.
-   [ ] SQLite schema and sample queries.
-   [ ] Flask dashboard.
-   [ ] Unit and integration test results.
-   [ ] Screenshots of your own lab demonstration.
-   [ ] A short report describing limitations and false positives.
-   [ ] A demo showing a test event becoming a detection alert.

### Definition of done

The MVP is complete when you can generate a controlled failed SSH
authentication event in your isolated lab, see it in the server logs,
parse it, count it in the configured rolling window, create an alert,
persist it in SQLite, and display it in your local dashboard.

You should also be able to explain every stage and reproduce the demo
from a clean setup.

------------------------------------------------------------------------

## 15. Working rules for yourself

1.  Build one phase at a time.
2.  Do not copy a complete implementation before understanding the
    component.
3.  Commit working milestones to Git.
4.  Write tests before adding more complexity.
5.  Keep sample data sanitized and reproducible.
6.  Record commands and errors in your project notes.
7.  Do not add automatic blocking until detection and recovery are
    tested.
8.  When something fails, isolate the failing component rather than
    rewriting the whole project.

**Recommended first action:** Complete Phase 0 and Phase 1. Your first
milestone is a working Ubuntu lab where you can inspect SSH
authentication logs. Only then start writing the Python parser.
