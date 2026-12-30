# LogSentry – Brute-force Login Detector

## Overview
LogSentry is a Python-based cybersecurity tool that analyses authentication logs and detects potential brute-force login attempts using a sliding time-window algorithm.

## Features
- Parses authentication log entries.
- Tracks failed login attempts by IP address and username.
- Detects brute-force activity using a configurable threshold and time window.
- Generates security alerts for suspicious login activity.
- Displays failed login statistics by IP address.
- Includes automated tests using Pytest.

## Detection Logic
LogSentry detects a potential brute-force attack when an IP address and username combination has at least **5 failed login attempts within 2 minutes**.

## Project Structure
```text
logsentry/
├── logs/
│   └── auth.log
├── src/
│   ├── __init__.py
│   ├── config.py
│   ├── detector.py
│   └── parser.py
├── tests/
│   ├── __init__.py
│   └── test_detector.py
├── main.py
└── README.md
```

## Requirements
- Python 3.11+
- Pytest

## Installation
```bash
git clone [YOUR_REPOSITORY_URL]
cd logsentry
python -m venv venv
source venv/bin/activate
python -m pip install pytest
```

## Usage
```bash
python main.py
```

## Run Tests
```bash
python -m pytest -v
```

## Technologies Used
- Python
- Regular expressions / datetime parsing
- Collections (Counter, defaultdict, deque)
- Pytest

## Project Status
Completed initial implementation and automated testing.

## Disclaimer
This project is intended for educational and defensive cybersecurity purposes. The included authentication logs are sample data.
