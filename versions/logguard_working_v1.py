"""LogGuard working v1 checkpoint.

This file preserves the first working prototype before the next refactoring stage.
Run the current program from the repository root with `py .\logguard.py`.
"""

import json
from datetime import datetime

log_file = open("sample_logs/test.log", "r")

failed_by_ip = {}
users_by_ip = {}
failed_times_by_ip = {}
user_attempts_by_ip = {}
alerts = []
ignored_lines = 0

for line_number, line in enumerate(log_file, start=1):
    line = line.strip()

    if not line:
        continue

    print(line_number, line)
    parts = line.split()

    if (
        len(parts) != 5
        or parts[1] not in ["INFO", "WARN"]
        or parts[2] not in ["login_failed", "login_success"]
        or not parts[3].startswith("user=")
        or not parts[4].startswith("ip=")
    ):
        print("IGNORED: malformed log entry")
        ignored_lines += 1
        continue

    timestamp = parts[0]
    event = parts[2]
    user = parts[3].replace("user=", "")
    ip = parts[4].replace("ip=", "")

    try:
        event_time = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        print("IGNORED: invalid timestamp")
        ignored_lines += 1
        continue

    if event == "login_failed":
        if ip not in failed_times_by_ip:
            failed_times_by_ip[ip] = []

        failed_times_by_ip[ip].append(event_time)

        while failed_times_by_ip[ip]:
            oldest_failure = failed_times_by_ip[ip][0]
            age = event_time - oldest_failure

            if age.total_seconds() > 60:
                failed_times_by_ip[ip].pop(0)
            else:
                break

        failed_by_ip[ip] = len(failed_times_by_ip[ip])

        if failed_by_ip[ip] == 5:
            first_failure = failed_times_by_ip[ip][0]
            latest_failure = failed_times_by_ip[ip][-1]
            seconds = (latest_failure - first_failure).total_seconds()

            print(
                "[HIGH] LG001:",
                ip,
                "has",
                failed_by_ip[ip],
                "failed login attempts within",
                seconds,
                "seconds",
            )

            alerts.append({
                "rule_id": "LG001",
                "severity": "HIGH",
                "ip": ip,
                "failed_attempts": failed_by_ip[ip],
                "time_window_seconds": seconds,
                "timestamp": timestamp,
                "evidence_line": line_number,
            })

        if ip not in user_attempts_by_ip:
            user_attempts_by_ip[ip] = []

        while user_attempts_by_ip[ip]:
            oldest_attempt = user_attempts_by_ip[ip][0]
            oldest_time = oldest_attempt[1]
            age = event_time - oldest_time

            if age.total_seconds() > 60:
                user_attempts_by_ip[ip].pop(0)
            else:
                break

        previous_recent_users = []

        for attempted_user, attempt_time in user_attempts_by_ip[ip]:
            if attempted_user not in previous_recent_users:
                previous_recent_users.append(attempted_user)

        new_user = user not in previous_recent_users
        user_attempts_by_ip[ip].append((user, event_time))

        recent_users = []

        for attempted_user, attempt_time in user_attempts_by_ip[ip]:
            if attempted_user not in recent_users:
                recent_users.append(attempted_user)

        users_by_ip[ip] = recent_users

        if new_user and len(recent_users) == 3:
            print(
                "[HIGH] LG002:",
                ip,
                "targeted",
                recent_users,
                "within 60 seconds",
            )

            alerts.append({
                "rule_id": "LG002",
                "severity": "HIGH",
                "ip": ip,
                "users": recent_users.copy(),
                "time_window_seconds": 60,
                "timestamp": timestamp,
                "evidence_line": line_number,
            })

    elif event == "login_success":
        if ip in failed_times_by_ip:
            while failed_times_by_ip[ip]:
                oldest_failure = failed_times_by_ip[ip][0]
                age = event_time - oldest_failure

                if age.total_seconds() > 60:
                    failed_times_by_ip[ip].pop(0)
                else:
                    break

            failed_by_ip[ip] = len(failed_times_by_ip[ip])
        else:
            failed_by_ip[ip] = 0

        previous_failures = failed_by_ip[ip]

        if previous_failures >= 3:
            print(
                "[CRITICAL] LG003:",
                ip,
                "logged in after",
                previous_failures,
                "failed attempts",
            )

            alerts.append({
                "rule_id": "LG003",
                "severity": "CRITICAL",
                "ip": ip,
                "user": user,
                "failed_attempts": previous_failures,
                "time_window_seconds": 60,
                "timestamp": timestamp,
                "evidence_line": line_number,
            })

        print("Successful login:", user, ip)
        failed_by_ip[ip] = 0
        failed_times_by_ip[ip] = []

print()
print("Failed login counts:", failed_by_ip)
print("Users targeted:", users_by_ip)
print("Failed login times:", failed_times_by_ip)

print()
print("Stored alerts:", alerts)
print("Number of stored alerts:", len(alerts))
print("Ignored malformed lines:", ignored_lines)

log_file.close()

alert_file = open("alerts.json", "w")
json.dump(alerts, alert_file, indent=4)
alert_file.close()

print("Alerts saved to alerts.json")
