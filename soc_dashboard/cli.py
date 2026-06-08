"""Command-line interface for the SOC log analysis dashboard."""

from __future__ import annotations

import argparse
import sys

from . import db, report
from .detectors import DETECTORS
from .engine import analyze


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-dashboard",
        description="Ingest a normalized security-event-log CSV into SQLite and "
                    "scan it for brute force, password spray, impossible travel, "
                    "and privilege-escalation patterns.",
    )
    parser.add_argument("logfile", help="Path to a normalized security-log CSV")
    parser.add_argument(
        "--checks", nargs="+", choices=sorted(DETECTORS.keys()), metavar="CHECK",
        help="Run only these detectors (default: run all). "
             f"Choices: {', '.join(sorted(DETECTORS.keys()))}",
    )
    parser.add_argument("--db", metavar="PATH", default=":memory:",
                        help="Persist ingested events to this SQLite file "
                             "(default: in-memory, discarded on exit)")
    parser.add_argument("--csv", metavar="PATH", help="Write alerts to a CSV file")
    parser.add_argument("--html", metavar="PATH",
                        help="Write a self-contained HTML dashboard (with charts) to this path")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="Suppress the console table (useful with --csv/--html)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        alerts, conn = analyze(args.logfile, db_path=args.db, enabled=args.checks)
    except FileNotFoundError:
        parser.error(f"log file not found: {args.logfile}")
    except ValueError as exc:
        parser.error(str(exc))

    event_count = db.event_count(conn)

    if not args.quiet:
        print(report.to_console(alerts))
        print(f"\n({event_count} events ingested"
              + (f", stored in {args.db}" if args.db != ":memory:" else "") + ")")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            fh.write(report.to_csv(alerts))
        print(f"\nCSV report written to {args.csv}", file=sys.stderr)

    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(report.to_html(alerts, csv_path=args.logfile, event_count=event_count))
        print(f"HTML dashboard written to {args.html}", file=sys.stderr)

    conn.close()
    return 1 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())
