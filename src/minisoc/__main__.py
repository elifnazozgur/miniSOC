import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys

from .incidents import build_incidents, render_incidents
from .ingest import read_events
from .pipeline import DEFAULT_RULES, detect_alerts, load_rules
from .web import run_server


def main() -> None:
    parser = argparse.ArgumentParser(description="Detect suspicious activity in SSH logs.")
    parser.add_argument(
        "log",
        nargs="?",
        help="OpenSSH, CSV or JSON input file, or '-' to read from stdin",
    )
    parser.add_argument("--year", type=int, default=datetime.now(timezone.utc).year)
    parser.add_argument("--db", type=Path, help="SQLite file for persisting alerts")
    parser.add_argument("--html", type=Path, help="Write a ranked incident queue as HTML")
    parser.add_argument(
        "--format",
        choices=("ssh", "csv", "json"),
        help="Input format, inferred from the extension by default",
    )
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="Rule settings YAML")
    parser.add_argument(
        "--correlate-by",
        choices=("source", "source_or_account"),
        default="source",
        help="Correlation key: host+source IP (default) or host+source IP/target account",
    )
    parser.add_argument("--serve", action="store_true", help="Launch local interactive web UI")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for --serve")
    parser.add_argument("--port", type=int, default=8000, help="Bind port for --serve")
    parser.add_argument("--open", action="store_true", help="Open browser when using --serve")
    args = parser.parse_args()

    if not 1 <= args.year <= 9999:
        parser.error("--year must be between 1 and 9999")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")

    if args.serve:
        try:
            run_server(
                host=args.host,
                port=args.port,
                rules_path=args.rules,
                open_browser=args.open,
            )
        except (OSError, ValueError) as error:
            parser.exit(1, f"miniSOC: {error}\n")
        return

    if not args.log:
        parser.error("provide a log path, '-' for stdin, or --serve")

    reading_stdin = args.log == "-"
    log_path = None if reading_stdin else Path(args.log)

    if args.html is not None:
        for other in (log_path, args.db, args.rules):
            if other is not None and (
                args.html.resolve() == other.resolve()
                or (args.html.exists() and other.exists() and args.html.samefile(other))
            ):
                parser.error("--html must differ from the input log, database and rules file")

    suffix = "" if log_path is None else log_path.suffix.lower()
    input_format = args.format or {".csv": "csv", ".json": "json"}.get(suffix, "ssh")
    try:
        rules = load_rules(args.rules)
        if reading_stdin:
            events, ignored = read_events(sys.stdin, input_format, args.year)
        else:
            with log_path.open(encoding="utf-8-sig", errors="replace", newline="") as stream:
                events, ignored = read_events(stream, input_format, args.year)
        alerts = detect_alerts(events, rules)

        if args.db is not None:
            for other in (log_path, args.rules):
                if other is not None and (
                    args.db.resolve() == other.resolve()
                    or (args.db.exists() and args.db.samefile(other))
                ):
                    parser.error("--db must differ from the input and rules files")
            with closing(sqlite3.connect(args.db)) as connection, connection:
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        rule TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        hostname TEXT NOT NULL,
                        source_ip TEXT NOT NULL,
                        username TEXT NOT NULL,
                        details TEXT NOT NULL,
                        PRIMARY KEY (rule, timestamp, hostname, source_ip, username)
                    )
                """)
                connection.executemany("""
                    INSERT INTO alerts (rule, timestamp, hostname, source_ip, username, details)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (rule, timestamp, hostname, source_ip, username)
                    DO UPDATE SET details = excluded.details
                """, (
                    (
                        alert["rule"], alert["timestamp"], alert["hostname"],
                        alert["source_ip"], alert.get("username", ""),
                        json.dumps(alert, sort_keys=True),
                    )
                    for alert in alerts
                ))
        if args.html is not None:
            incidents = build_incidents(
                events,
                alerts,
                evidence_minutes=max(
                    rules[rule]["window_minutes"] for rule in ("R1", "R2", "R3")
                ),
                correlate_by=args.correlate_by,
            )
            args.html.write_text(
                render_incidents(incidents, len(events), ignored, events=events),
                encoding="utf-8",
            )
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"miniSOC: {error}\n")

    print(json.dumps({"parsed": len(events), "ignored": ignored, "alerts": alerts}, indent=2))


if __name__ == "__main__":
    main()
