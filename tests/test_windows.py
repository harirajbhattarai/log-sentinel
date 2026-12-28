from src.parser import analyse_log


def sample_log(tmp_path, entries):
    path = tmp_path / "synthetic.log"
    rows = [
        f"{time} demo sshd[123]: {kind} for {user} from {ip} port 43210 ssh2\n"
        for time, kind, user, ip in entries
    ]
    path.write_text("".join(rows), encoding="utf-8")
    return path


def test_spread_out_failures_keep_total_signal_only(tmp_path):
    ip = "192.0.2.10"
    log = sample_log(
        tmp_path,
        [
            ("Dec 14 09:00:00", "Failed password", "demo", ip),
            ("Dec 14 09:05:01", "Failed password", "demo", ip),
        ],
    )
    report = analyse_log(log, threshold=2, window_minutes=5)
    assert report["alert_ips"] == [ip]
    assert report["burst_ips"] == []


def test_success_uses_current_account_streak_and_inclusive_boundary(tmp_path):
    ip = "2001:db8::1"
    log = sample_log(
        tmp_path,
        [
            ("Dec 14 09:00:00", "Failed password", "demo", ip),
            ("Dec 14 09:03:00", "Failed password", "other", ip),
            ("Dec 14 09:05:00", "Failed password", "demo", ip),
            ("Dec 14 09:05:00", "Accepted publickey", "other", ip),
            ("Dec 14 09:05:00", "Accepted password", "demo", ip),
            ("Dec 14 09:05:00", "Failed password", "demo", ip),
            ("Dec 14 09:05:01", "Accepted password", "demo", ip),
        ],
    )
    report = analyse_log(log, threshold=2, window_minutes=5)
    assert report["burst_ips"] == [ip]
    assert report["success_after_failures"] == [
        {"time": "Dec 14 09:05:00", "ip": ip, "user": "demo", "failures": 2}
    ]


def test_year_rollover_keeps_rolling_window(tmp_path):
    ip = "198.51.100.15"
    log = sample_log(
        tmp_path,
        [
            ("Dec 31 23:58:00", "Failed password", "demo", ip),
            ("Jan  1 00:01:00", "Failed password", "demo", ip),
            ("Jan  1 00:02:00", "Accepted password", "demo", ip),
        ],
    )
    report = analyse_log(log, threshold=2, window_minutes=5)
    assert report["burst_ips"] == [ip]
    assert len(report["success_after_failures"]) == 1
    assert report["skipped_timestamps"] == 0


def test_shared_username_on_another_host_does_not_create_a_success_alert(tmp_path):
    log = tmp_path / "aggregated.log"
    log.write_text(
        "Dec 14 09:00:00 alpha sshd[123]: Failed password for demo from 192.0.2.10 port 43210 ssh2\n"
        "Dec 14 09:00:01 alpha sshd[123]: Failed password for demo from 192.0.2.10 port 43210 ssh2\n"
        "Dec 14 09:00:02 beta sshd[123]: Accepted password for demo from 192.0.2.10 port 43210 ssh2\n",
        encoding="utf-8",
    )
    report = analyse_log(log, threshold=2)
    assert report["burst_ips"] == ["192.0.2.10"]
    assert report["success_after_failures"] == []


def test_skipped_timestamp_still_contributes_to_file_totals(tmp_path):
    ip = "203.0.113.15"
    log = sample_log(
        tmp_path,
        [
            ("Dec 14 09:03:00", "Failed password", "demo", ip),
            ("Dec 14 09:01:00", "Failed password", "demo", ip),
            ("Dec 14 09:04:00", "Accepted password", "demo", ip),
        ],
    )
    report = analyse_log(log, threshold=2, window_minutes=5)
    assert report["failed_logins"] == 2
    assert report["alert_ips"] == [ip]
    assert report["skipped_timestamps"] == 1
    assert report["success_after_failures"] == []
