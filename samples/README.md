# Sample logs for manual demos

The automated test suite runs against small, deterministic synthetic
CSVs (`tests/fixtures/generate.py`), so it doesn't depend on any real
log exports. To see the tool work against **real** Windows Security
event data for a demo or write-up, you have two options.

## Option 1: Export from your own machine (recommended)

The tool consumes a flat, normalized CSV with this schema:

```
timestamp,event_id,account,source_ip,logon_type,workstation,target_account,group_name
```

`timestamp` must be ISO-8601 (`2024-01-15T08:00:00`); `account`,
`event_id`, and `timestamp` are required, the rest are optional per row.

You can produce this directly from a Windows host's Security log with
PowerShell's `Get-WinEvent`. For example, to export recent logon and
account-management events:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4720,4728,4732} |
  Select-Object TimeCreated, Id,
    @{n='Account';e={$_.Properties[5].Value}},
    @{n='SourceIp';e={$_.Properties[18].Value}},
    @{n='LogonType';e={$_.Properties[8].Value}},
    @{n='Workstation';e={$_.Properties[11].Value}},
    @{n='TargetAccount';e={$_.Properties[5].Value}},
    @{n='GroupName';e={$_.Properties[13].Value}} |
  Export-Csv -Path events.csv -NoTypeInformation
```

The exact `Properties[]` indices vary by event ID — inspect a sample
event with `$_.Properties | Format-List` and adjust the mapping, then
rename the exported headers to match the schema above (lower-case,
matching `timestamp,event_id,account,...`).

This is the most authentic option: it's *your* data, with no
authorization concerns, and it exercises the full CSV-parsing path
against the quirks of real exports (timezone formats, blank fields,
service accounts, etc.).

## Option 2: Public detection-engineering datasets

If you want logs that already contain known-bad activity to validate
detection rates against, look at:

- **Splunk's BOTS (Boss of the SOC) datasets** — https://github.com/splunk/botsv3
  Large, labeled "purple team" datasets built specifically for SOC
  analyst training; include Windows event logs alongside other sources.
- **Mordor / OTRF Security Datasets** — https://github.com/OTRF/Security-Datasets
  ATT&CK-mapped datasets generated from documented attack emulations,
  including Windows Security event logs in JSON/EVTX form.

These are large and published for research/training, so they aren't
vendored here — download what you need, convert the relevant fields
into the CSV schema above, and run:

```
python -m soc_dashboard.cli events.csv --html report.html
```

Keep any downloaded/exported logs out of the repo (the `.gitignore`
already excludes `*.sqlite3` and generated reports) — they may contain
real account names and IPs that shouldn't be published.
