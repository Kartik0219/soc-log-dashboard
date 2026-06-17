# SOC Log Analysis Dashboard

A command-line tool that ingests normalized Windows security-event logs
into SQLite and scans them for the patterns a SOC analyst triages every
day — brute force, password spraying, impossible travel, and
privilege-escalation chains — producing console, CSV, and
self-contained HTML dashboard reports with embedded charts.

```
$ python -m soc_dashboard.cli events.csv

Severity | Category             | Account    | Source IP | First Seen          | Summary
---------+----------------------+------------+-----------+---------------------+----------------------------------------------------------------------
HIGH     | Privilege Escalation | svc_backup | -         | 2024-01-15 08:00:00 | Account 'svc_backup' was created and added to 'Domain Admins' only 0:06:00 later - unusually fast provisioning
HIGH     | Privilege Escalation | tjones     | -         | 2024-01-15 10:00:00 | Account 'tjones' absorbed 5 failed logons and was then added to 'Administrators' within 15 minutes - possible compromise followed by privilege escalation

2 alert(s) - 2 high, 0 medium, 0 low
```

## What it detects

| Detector | Signal | Why it matters |
|---|---|---|
| **Brute force** | One source IP racking up ≥ N failed logons (4625) against one account within a rolling time window | Classic credential-guessing against a single high-value account |
| **Password spray** | One source IP attempting logons against many distinct accounts within a short window | Low-and-slow technique designed to dodge per-account lockout policies |
| **Impossible travel** | The same account logs on successfully from two locations whose great-circle distance implies an unrealistic travel speed | Strong signal of credential theft / session replay from a remote location |
| **Privilege escalation — fast-tracked account** | An account is created (4720) and added to a sensitive group (4728/4732, e.g. Domain Admins) within minutes | Legitimate provisioning involves an approval delay; backdoor accounts don't wait |
| **Privilege escalation — post-compromise** | An account absorbs a burst of failed logons and is shortly afterwards added to a sensitive group | Suggests the attacker succeeded and immediately moved to consolidate access |

Each alert includes a severity rating (`low`/`medium`/`high`) and
structured evidence (counts, timestamps, gap durations, group names,
etc.) so you can verify *why* something was flagged.

### MITRE ATT&CK mapping

Every alert is tagged with the [MITRE ATT&CK](https://attack.mitre.org/)
technique it represents — shown in the console table and CSV, and rendered as
clickable badges in the HTML dashboard, so findings speak the same language as
enterprise SIEM/EDR content:

| Detector | ATT&CK technique |
|---|---|
| Brute force | [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| Password spray | [T1110.003 — Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |
| Impossible travel | [T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| Priv-esc — fast-tracked account | [T1136 — Create Account](https://attack.mitre.org/techniques/T1136/) + [T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/) |
| Priv-esc — post-compromise | [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) + [T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/) |

## Installation

```bash
git clone <this-repo>
cd soc-log-dashboard
python -m venv venv
# Windows: venv\Scripts\activate   |   macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
```

Requires Python 3.10+ and [matplotlib](https://matplotlib.org/) (used
to render the dashboard's charts; installed via `requirements.txt`).
Everything else — CSV parsing, SQLite storage, detection — uses only
the standard library.

## Usage

```bash
# Run every detector and print a console report
python -m soc_dashboard.cli events.csv

# Run specific detectors only
python -m soc_dashboard.cli events.csv --checks brute_force impossible_travel

# Persist ingested events to a SQLite file instead of an in-memory DB
python -m soc_dashboard.cli events.csv --db events.sqlite3

# Export machine-readable / shareable reports
python -m soc_dashboard.cli events.csv --csv alerts.csv --html dashboard.html

# Suppress the console table (handy alongside --csv/--html)
python -m soc_dashboard.cli events.csv -q --html dashboard.html
```

Run `python -m soc_dashboard.cli --help` for the full option list. The
process exits with status `1` if any alerts were raised and `0` if the
log looked clean — handy for scripting/CI checks.

## Input format

The tool consumes a flat, normalized CSV (not raw EVTX) so it can focus
on detection logic rather than event-log parsing minutiae:

```
timestamp,event_id,account,source_ip,logon_type,workstation,target_account,group_name
```

Only `timestamp`, `event_id`, and `account` are required; the rest are
optional per row and used by specific detectors (e.g. `target_account`
and `group_name` for privilege-escalation chains). `samples/README.md`
explains how to export real Windows Security logs into this shape with
`Get-WinEvent`, plus pointers to public detection-engineering datasets.

## How it's built

```
soc_dashboard/
├── models.py            # LogEvent / Alert dataclasses + Windows event-ID constants
├── geoip.py             # Static IP→location lookup + haversine distance for impossible travel
├── ingest.py            # Normalized-CSV parser with fail-fast validation
├── db.py                # SQLite schema, connection, insert/fetch helpers
├── engine.py            # Loads events once, fans them out to every detector
├── detectors/
│   ├── brute_force.py        # Rolling-window failed-logon and password-spray counters
│   ├── impossible_travel.py  # Geo distance + implied-speed analysis between consecutive logons
│   └── priv_escalation.py    # Account-creation / failed-logon → sensitive-group-add chains
├── report.py            # Console table, CSV, and self-contained HTML+chart renderers
└── cli.py               # argparse front-end
```

Events are ingested once (`engine.analyze`) and the in-memory list is
shared across all detectors, so adding a new check is as simple as
dropping a module with a `detect(events) -> list[Alert]` function into
`detectors/` and registering it in `detectors/__init__.py`.

## Testing

The test suite uses small, deterministic **synthetic** CSV fixtures
(`tests/fixtures/generate.py`) — each one isolates exactly one
suspicious pattern (or none, for the "normal activity" baseline), so
the tests assert both that real signals are caught and that benign
activity stays quiet.

```bash
pip install -r requirements-dev.txt
pytest
```

To regenerate the fixtures after changing detection logic or adding new
scenarios:

```bash
python tests/fixtures/generate.py
```

## Design notes & limitations

- **Heuristic, not signature-based.** Every detector uses statistical
  thresholds (failed-logon counts per window, distance/speed cutoffs,
  provisioning-gap durations) tuned against the synthetic fixtures.
  Real environments are noisier — expect to tune the constants at the
  top of each detector module (window sizes, thresholds) for your org,
  and treat `low`/`medium` alerts as leads to investigate.
- **Static GeoIP lookup.** `geoip.py` ships a small built-in table of
  example locations rather than calling a live geolocation service, so
  the tool runs fully offline and deterministically. A production
  version would plug in a real GeoIP database (e.g. MaxMind GeoLite2).
- **Single-pass, in-memory.** Logs are loaded fully into memory once
  per run. This is fine for exercise-sized exports (thousands of rows);
  very large logs would need a streaming/chunked redesign.

## Ethical use

This tool only **reads** existing log exports — it does not collect
live telemetry or interact with any network or directory service. Only
run it against logs you are authorized to analyze (your own machines,
or published training/research datasets such as those listed in
`samples/README.md`).
