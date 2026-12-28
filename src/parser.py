import argparse
import json
import re
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

THRESHOLD = 5
SAMPLES = Path(__file__).resolve().parents[1] / "samples"
FAILED_PASSWORD = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd(?:\[\d+\])?: Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+(?: ssh2)?\s*$"
)


def parse_failed_sign_in(line):
    match = FAILED_PASSWORD.match(line)
    if match is None:
        return None

    fields = match.groupdict()
    try:
        fields["ip"] = str(ip_address(fields["ip"]))
    except ValueError:
        return None
    return fields


def analyse_log(path, threshold=THRESHOLD):
    total_lines = 0
    malformed_failures = 0
    attempts = Counter()

    with Path(path).open(encoding="utf-8", errors="replace") as log:
        for line in log:
            total_lines += 1
            event = parse_failed_sign_in(line)
            if event is not None:
                attempts[event["ip"]] += 1
            elif "Failed password" in line:
                malformed_failures += 1

    attempts_by_ip = dict(attempts.most_common())
    return {
        "file": str(path),
        "total_lines": total_lines,
        "failed_logins": sum(attempts.values()),
        "malformed_failures": malformed_failures,
        "attempts_by_ip": attempts_by_ip,
        "alert_ips": [ip for ip, count in attempts_by_ip.items() if count >= threshold],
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
    cli.add_argument("--json", action="store_true", help="Write the reports as JSON.")
    args = cli.parse_args()
    if args.threshold < 1:
        cli.error("--threshold must be at least 1")

    paths = args.file or [SAMPLES / "auth2.log", SAMPLES / "auth.log"]
    try:
        reports = [analyse_log(path, args.threshold) for path in paths]
    except OSError as error:
        cli.exit(1, f"{cli.prog}: {error}\n")

    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for report in reports:
            print_report(report)


if __name__ == "__main__":
    main()
