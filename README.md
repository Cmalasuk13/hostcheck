# hostcheck

[![CI](https://github.com/Cmalasuk13/hostcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/Cmalasuk13/hostcheck/actions)

A small command-line tool that answers the question every operations shift starts with: **is everything up, and is anything
about to break?** It reads a list of checks from a file, runs them all at once, and reports what is healthy, slow or
down. It uses only the Python standard library.

| Check | What it tells you |
|---|---|
| `tcp` | A port accepts connections, and how fast |
| `http` | A web address returns the status you expect (redirects followed) |
| `tls_cert` | A certificate is trusted, and how many days it has left |
| `dns` | A name resolves, optionally to the address you expect |
| `disk` | A filesystem is under its usage limits |

## Quick start

```bash
git clone https://github.com/Cmalasuk13/hostcheck.git
cd hostcheck
pip install -e .

python samples/demo.py          # runs against servers on your own machine, so it works offline
```

For your own systems, copy `samples/inventory.example.toml` to `inventory.toml`, edit it, then:

```bash
hostcheck validate inventory.toml            # catch typos before running anything
hostcheck run inventory.toml                 # text report
hostcheck run inventory.toml --only-problems
hostcheck run inventory.toml --format html -o report.html
hostcheck run inventory.toml --format json -o report.json
```

## Example output

```
OK      Web app health page                http  HTTP 200 (27 ms)
WARN    Reports page (slow)                http  HTTP 200 but slow (426 ms, limit 250 ms)
CRIT    Billing API                        http  expected HTTP 200, got 500
OK      Web server port                    tcp   port open (1 ms)
CRIT    Database port (nothing listening)  tcp   connection refused (nothing is listening)
OK      Local DNS                          dns   resolves to 127.0.0.1 (0 ms)
OK      Disk space on /                    disk  5% used, 30.0 GB free

7 checks: 4 OK, 1 WARN, 2 CRIT
```

`samples/demo-report.html` is the same run as a web page.

## Exit status

hostcheck follows the Nagios plugin convention, so it drops into cron jobs, scripts and existing monitoring:

| Code | Meaning |
|---|---|
| 0 | everything OK |
| 1 | at least one WARN |
| 2 | at least one CRIT |
| 3 | at least one UNKNOWN (a check could not be evaluated) |
| 4 | the inventory file or command line was wrong |

```bash
hostcheck run inventory.toml --only-problems || mail -s "hostcheck alert" ops@example.com
```

## Design notes

- **Concurrent.** Checks run in a thread pool (16 at a time by default, set with `workers`), so 64 checks that each
  wait out a 5 second timeout finish in about 20 seconds instead of 320. Results keep inventory order regardless of
  which finishes first.
- **A failed check is a result, not a crash.** A refused connection is `CRIT`. A bug inside one check becomes
  `UNKNOWN` and the others still run.
- **Strict config.** Unknown keys, bad ports, reversed thresholds and wrong types are rejected with the check's position
  and name (`check #2 (DB): missing port`). A typo should never silently produce a check that does nothing.
- **Only http and https.** `file://` and other URL schemes are refused when the inventory is loaded, since an inventory
  file is exactly the kind of thing that gets copied from somewhere else.
- **Certificates are verified, not just read.** The TLS check uses the system trust store and the expected hostname, so a
  self-signed, mismatched or expired certificate is a `CRIT` with the reason, not a pass with a date.
- **Thresholds are testable.** The expiry rules are a pure function (`classify_cert_days`) tested at every boundary.
- **HTML is escaped.** Names and error text can come from remote servers, so the report escapes everything and sets a
  strict Content-Security-Policy. There is a test for this.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The suite starts real servers on localhost (an HTTP server that returns chosen statuses and delays, a TLS server with a
self-signed certificate, open and closed TCP ports) so the checks are exercised against real network behaviour, not
mocks. Disk thresholds and certificate dates are tested at their boundaries.

## Limitations

- It runs from one place. It tells you what is reachable from the machine running it, not from everywhere.
- No ICMP ping (it needs elevated privileges). Use a `tcp` check on a port you expect to be open.
- `disk` checks the machine running hostcheck. Checking remote disks needs an agent or SSH, which is out of scope.
- No history or alert de-duplication. Pair it with cron and your mail or chat tooling.

## Roadmap

- [ ] Checks over SSH (disk, load, a service is running)
- [ ] `--watch` mode that re-runs on an interval
- [ ] Prometheus text output
- [ ] Per-check tags and `--only-tag`

## License

MIT
