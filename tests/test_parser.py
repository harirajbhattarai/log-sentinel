import json
import subprocess
import sys
from pathlib import Path

from src.parser import analyse_log, parse_failed_sign_in

ROOT = Path(__file__).resolve().parents[1]


def test_extracts_timestamp_user_and_ipv6():
    line = (
        "Dec  4 09:12:01 server sshd[1201]: Failed password for invalid user test "
        "from 2001:0db8::5 port 52311 ssh2\n"
    )
    assert parse_failed_sign_in(line) == {
        "time": "Dec  4 09:12:01",
        "user": "test",
        "ip": "2001:db8::5",
    }


def test_malformed_lines_do_not_count(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 14 09:12:01 server sshd[1201]: Failed password for test from bad-ip port 52311 ssh2\n"
        "Dec 14 09:12:01 server sshd[1201]: Failed password for test\n"
        "Dec 14 09:12:01 server sshd[1201]: Accepted password for test from 192.0.2.10 port 52311 ssh2\n",
        encoding="utf-8",
    )
    report = analyse_log(log)
    assert report["total_lines"] == 3
    assert report["failed_logins"] == 0
    assert report["malformed_failures"] == 2
    assert report["alert_ips"] == []


def test_sample_threshold_boundary():
    report = analyse_log(ROOT / "samples" / "auth.log")
    assert report["total_lines"] == 10
    assert report["failed_logins"] == 8
    assert report["attempts_by_ip"] == {
        "203.0.113.45": 5,
        "198.51.100.7": 2,
        "192.0.2.10": 1,
    }
    assert report["alert_ips"] == ["203.0.113.45"]


def test_json_cli_preserves_file_order_and_applies_threshold():
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "src/parser.py",
            "--file",
            "samples/auth.log",
            "--file",
            "samples/auth2.log",
            "--threshold",
            "6",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    first, second = json.loads(result.stdout)
    assert first["file"] == "samples/auth.log"
    assert first["alert_ips"] == []
    assert second["file"] == "samples/auth2.log"
    assert second["failed_logins"] == 7
    assert second["alert_ips"] == ["198.51.100.23"]


def test_missing_file_returns_error_without_json(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "src/parser.py",
            "--file",
            "samples/auth.log",
            "--file",
            str(tmp_path / "missing.log"),
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert not result.stdout
    assert "missing.log" in result.stderr
