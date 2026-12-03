# SSH Brute-Force Detection System

A defensive cybersecurity and mini Intrusion Detection System (IDS) project for parsing OpenSSH authentication logs (in Python and C++17), detecting repeated failed login attempts over a rolling time window, persisting events and alerts in SQLite, and visualizing activity in a local read-only Flask dashboard.

> **Safety Notice:** Use only on systems and networks you own or have explicit permission to test. Do not commit real server logs, credentials, private keys, or sensitive IP inventories.

## Repository Structure

```text
ssh-bruteforce-detector/
├── README.md
├── BUILD_PLAN.md
├── learning_topics.md
├── ssh_brute_force_detection_project_roadmap.md
├── requirements.txt
├── .gitignore
├── config/
│   └── detector.example.toml
├── docs/
│   ├── ARCHITECTURE.md
│   ├── TEST_PLAN.md
│   └── SECURITY_NOTES.md
├── sample_logs/
│   ├── failed_password.log
│   ├── invalid_user.log
│   ├── successful_login.log
│   └── mixed_edge_cases.log
├── python_engine/
│   ├── __init__.py
│   ├── parser.py
│   ├── detector.py
│   ├── collector.py
│   ├── database.py
│   └── main.py
├── cpp_engine/
│   ├── CMakeLists.txt
│   ├── include/ssh_parser.hpp
│   ├── src/
│   │   ├── ssh_parser.cpp
│   │   └── main.cpp
│   └── tests/test_ssh_parser.cpp
├── dashboard/
│   ├── __init__.py
│   ├── app.py
│   ├── templates/index.html
│   └── static/style.css
├── tests/
│   ├── test_parser.py
│   ├── test_detector.py
│   ├── test_cpp_comparison.py
│   ├── test_collector.py
│   ├── test_database.py
│   ├── test_dashboard.py
│   └── test_integration.py
└── data/
```

## Setup & Build

### 1. Python Environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp config/detector.example.toml config/detector.toml
```

### 2. C++17 Parser (`cpp_engine`)

Requires `g++` (C++17) and `cmake`:

```bash
cmake -S cpp_engine -B cpp_engine/build
cmake --build cpp_engine/build
```

Run the C++ CLI parser against a sample log:

```bash
./cpp_engine/build/ssh_parser < sample_logs/failed_password.log
```

## Running the Detection Pipeline & Dashboard

1. **One-shot sample log ingestion into SQLite (`data/detector.db`):**
   ```bash
   .venv/bin/python -m python_engine.main --file sample_logs/failed_password.log --db data/detector.db
   ```

2. **Live incremental tailing (persists inode/offset across restarts):**
   ```bash
   .venv/bin/python -m python_engine.main --config config/detector.toml --follow
   ```

3. **Start the read-only local Flask dashboard (`127.0.0.1:5000`):**
   ```bash
   .venv/bin/python -m dashboard.app --db data/detector.db --host 127.0.0.1 --port 5000
   ```
   Open `http://127.0.0.1:5000` in your browser.

## Running Tests

```bash
# Python unit, C++ parity, database, dashboard, and integration tests
.venv/bin/python -m unittest discover -v tests

# C++17 unit tests
ctest --test-dir cpp_engine/build --output-on-failure
```

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Test Plan & Verification Summary](docs/TEST_PLAN.md)
- [Security Notes & Safe Response](docs/SECURITY_NOTES.md)
- [Project Roadmap](ssh_brute_force_detection_project_roadmap.md)
- [Build Plan](BUILD_PLAN.md)
- [Learning Topics](learning_topics.md)
