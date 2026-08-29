# LogGuard

LogGuard is a Python cybersecurity log-monitoring and threat-detection prototype built step by step as a practical defensive-security project.

It reads authentication-style log entries, validates them, tracks recent activity per IP address, correlates events inside a 60-second sliding window, generates structured alerts, and writes the results to `alerts.json`.

## Current detection rules

- **LG001 — HIGH:** 5 failed login attempts from the same IP within 60 seconds.
- **LG002 — HIGH:** 3 different usernames targeted by the same IP within 60 seconds.
- **LG003 — CRITICAL:** a successful login after 3 or more failed login attempts from the same IP within the previous 60 seconds.

## Other features

- Reads logs line by line.
- Validates log structure before processing it.
- Ignores malformed entries instead of crashing.
- Parses ISO-style UTC timestamps.
- Tracks state per IP address.
- Uses sliding time windows to remove stale events.
- Prevents repeated LG002 alerts for the same three-user condition.
- Stores rule ID, severity, IP address, timestamp, and evidence line.
- Generates a machine-readable JSON alert report.
- Resets failed-login state after a successful login.

## Expected log format

```text
2026-08-29T01:00:00Z WARN login_failed user=bob ip=192.0.2.10
2026-08-29T01:00:50Z INFO login_success user=admin ip=192.0.2.10
```

Each valid line contains:

```text
timestamp level event user=<username> ip=<ip-address>
```

## Run the prototype

From the repository folder:

```powershell
py .\logguard.py
```

LogGuard reads:

```text
sample_logs/test.log
```

and generates:

```text
alerts.json
```

`alerts.json` is intentionally ignored by Git because it is generated every time the program runs.

## Project structure

```text
LogGuard/
├── logguard.py
├── README.md
├── .gitignore
├── sample_logs/
│   └── test.log
└── versions/
    └── logguard_working_v1.py
```

## Example attack sequence

```text
bob   fails
alice fails
admin fails   -> LG002
bob   fails
alice fails   -> LG001
admin succeeds -> LG003
```

## Learning goals

This project is being used to practise both Python and defensive cybersecurity concepts, including:

- log files and log entries
- authentication events
- IP addresses
- event correlation
- detection rules
- severity levels
- evidence collection
- dictionaries and lists
- loops and conditions
- file I/O
- JSON
- input validation
- error handling
- datetime parsing
- sliding time windows
- state management
- alert deduplication

## Status

**Prototype v1 — working.**

The current version is a log-file analyser using simulated authentication logs. It is not yet connected directly to Windows Event Logs, Linux authentication logs, or a live login system.

Future stages can include refactoring into functions, automated tests, real operating-system log ingestion, persistent storage, and a web dashboard.
