import argparse
import json
import re
from collections import Counter, deque
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

THRESHOLD = 5
WINDOW_MINUTES = 5
SAMPLES = Path(__file__).resolve().parents[1] / "samples"
MONTHS = dict(
    zip(
        [
            "Jan",
            "Feb",
            "Mar",
            "Apr",
            "May",
            "Jun",
            "Jul",
            "Aug",
            "Sep",
            "Oct",
            "Nov",
            "Dec",
        ],
        range(1, 13),
        strict=True,
    )
)
SIGN_IN = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?(?:\[\d+\])?: "
    r"(?P<kind>Failed password|Accepted \S+) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+(?: ssh2)?\s*$"
)


def parse_sign_in(line):
    match = SIGN_IN.match(line)
    if match is None:
        return None

    fields = match.groupdict()
    try:
        fields["ip"] = str(ip_address(fields["ip"]))
    except ValueError:
        return None
    return fields


def parse_failed_sign_in(line):
    fields = parse_sign_in(line)
    if fields is None or fields.pop("kind") != "Failed password":
        return None
    fields.pop("host")
    return fields


class LogClock:
    """Order yearless syslog times within one file, including December rollover."""

    def __init__(self):
        self.latest = None

    def read(self, value):
        month, day, time = value.split()
        hour, minute, second = map(int, time.split(":"))
        year = self.latest.year if self.latest else 2000
        try:
            month_number = MONTHS[month]
            if self.latest and self.latest.month == 12 and month_number == 1:
                year += 1
            current = datetime(year, month_number, int(day), hour, minute, second)
        except (KeyError, ValueError):
            return None
        if self.latest and current < self.latest:
            return None
        self.latest = current
        return current


class SignInWindow:
    def __init__(self, threshold, minutes):
        self.threshold = threshold
        self.span_seconds = 60 * minutes
        self.failures = deque()
        self.by_ip = Counter()
        self.by_account = Counter()
        self.last_success = {}
        self.burst_ips = set()
        self.success_after_failures = []

    def record(self, event, timestamp, line_number):
        while (
            self.failures
            and (timestamp - self.failures[0][0]).total_seconds() > self.span_seconds
        ):
            _, previous_line, previous_account = self.failures.popleft()
            self.by_ip[previous_account[0]] -= 1
            if previous_line > self.last_success.get(previous_account, 0):
                self.by_account[previous_account] -= 1

        ip, user = event["ip"], event["user"]
        account = (ip, event["host"], user)
        if event["kind"] == "Failed password":
            self.failures.append((timestamp, line_number, account))
            self.by_ip[ip] += 1
            self.by_account[account] += 1
            if self.by_ip[ip] >= self.threshold:
                self.burst_ips.add(ip)
            return

        prior_failures = self.by_account[account]
        if prior_failures >= self.threshold:
            self.success_after_failures.append(
                {
                    "time": event["time"],
                    "ip": ip,
                    "user": user,
                    "failures": prior_failures,
                }
            )
        self.last_success[account] = line_number
        self.by_account[account] = 0


def analyse_log(path, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES):
    total_lines = 0
    malformed_failures = 0
    skipped_timestamps = 0
    attempts = Counter()
    clock = LogClock()
    window = SignInWindow(threshold, window_minutes)

    with Path(path).open(encoding="utf-8", errors="replace") as log:
        for line in log:
            total_lines += 1
            event = parse_sign_in(line)
            if event is None:
                if "Failed password" in line:
                    malformed_failures += 1
                continue
            if event["kind"] == "Failed password":
                attempts[event["ip"]] += 1
            timestamp = clock.read(event["time"])
            if timestamp is None:
                skipped_timestamps += 1
                continue
            window.record(event, timestamp, total_lines)

    attempts_by_ip = dict(attempts.most_common())
    return {
        "file": str(path),
        "total_lines": total_lines,
        "failed_logins": sum(attempts.values()),
        "malformed_failures": malformed_failures,
        "attempts_by_ip": attempts_by_ip,
        "alert_ips": [ip for ip, count in attempts_by_ip.items() if count >= threshold],
        "window_minutes": window_minutes,
        "burst_ips": sorted(window.burst_ips),
        "success_after_failures": window.success_after_failures,
        "skipped_timestamps": skipped_timestamps,
    }


def print_report(report):
    print("Report for", report["file"])
    print("Total lines:", report["total_lines"])
    print("Failed logins:", report["failed_logins"])
    if report["malformed_failures"]:
        print("Malformed failed sign-ins:", report["malformed_failures"])
    for ip, total in report["attempts_by_ip"].items():
        print(ip, "-", total, "failed attempts")
        if ip in report["alert_ips"]:
            print("ALERT: possible brute-force attack from", ip)
    for ip in report["burst_ips"]:
        print(f"Burst within {report['window_minutes']} minutes from {ip}")
    for event in report["success_after_failures"]:
        print(
            f"Successful sign-in for {event['user']} from {event['ip']} after {event['failures']} failures"
        )
    if report["skipped_timestamps"]:
        print("Sign-ins skipped for time-window checks:", report["skipped_timestamps"])


def main():
    cli = argparse.ArgumentParser(
        description="Summarise failed SSH sign-ins by IP address."
    )
    cli.add_argument(
        "--file",
        action="append",
        type=Path,
        help="SSH log path. Repeat for multiple logs.",
    )
    cli.add_argument(
        "--threshold", type=int, default=THRESHOLD, help="Failures per IP for an alert."
    )
    cli.add_argument(
        "--window-minutes",
        type=int,
        default=WINDOW_MINUTES,
        help="Window for timed signals.",
    )
    cli.add_argument("--json", action="store_true", help="Write the reports as JSON.")
    args = cli.parse_args()
    if args.threshold < 1:
        cli.error("--threshold must be at least 1")
    if args.window_minutes < 1:
        cli.error("--window-minutes must be at least 1")

    paths = args.file or [SAMPLES / "auth2.log", SAMPLES / "auth.log"]
    try:
        reports = [
            analyse_log(path, args.threshold, args.window_minutes) for path in paths
        ]
    except OSError as error:
        cli.exit(1, f"{cli.prog}: {error}\n")

    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            print_report(report)


if __name__ == "__main__":
    main()
