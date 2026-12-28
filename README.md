# Log Sentinel

Log Sentinel reads OpenSSH authentication logs in the syslog format used by the included samples. It counts failed password attempts by IP address and flags addresses that meet a configurable threshold. An alert is a signal to investigate.

## Run locally

```sh
python src/parser.py
python src/parser.py --file samples/auth.log --threshold 5
python src/parser.py --file samples/auth.log --file samples/auth2.log --json
```

Without `--file`, the CLI runs on both synthetic samples. Repeat `--file` to analyse more than one file. Each file has its own tally. Malformed failed-password records appear in a separate count and do not contribute to alerts. The JSON output contains a list of reports in input order.

## Checks

```sh
python -m pip install pytest==9.2.0 ruff==0.17.7
ruff check src/parser.py tests
python -m pytest -q
```

## Planned features

- [x] Parse SSH auth logs and count failed sign-ins by IP.
- [ ] Detect bursts within a time window.
- [ ] Flag a successful login after repeated failures.
- [ ] Send alerts to Discord or Slack.
