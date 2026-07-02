#!/usr/bin/env python3

import argparse
import csv
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

HEADERS = [
    "Status/Tag",
    "System Name",
    "Date/Time (UTC)",
    "Evidence Source",
    "Activity Description",
    "Details/Comments",
    "User",
]

def flatten(value):
    if isinstance(value, dict):
        for v in value.values():
            yield from flatten(v)
    elif isinstance(value, list):
        for v in value:
            yield from flatten(v)
    elif value is not None:
        yield str(value)

def get_meta(obj):
    sys = obj.get("Event", {}).get("System", {})
    provider = sys.get("Provider", {}).get("@Name", "")
    event_id = sys.get("EventID", {})
    if isinstance(event_id, dict):
        event_id = event_id.get("#text", "")
    timestamp = sys.get("TimeCreated", {}).get("@SystemTime", "")
    channel = sys.get("Channel", "")
    computer = sys.get("Computer", "")
    record = sys.get("EventRecordID", "")
    user = ""
    sec = sys.get("Security")
    if isinstance(sec, dict):
        user = sec.get("@UserID", "") or ""
    return timestamp, provider, channel, str(event_id), computer, record, user

def event_data_text(obj):
    event_data = obj.get("Event", {}).get("EventData", {})
    return " | ".join(flatten(event_data))

def parse_timestamp(value):
    """Parse EvtxECmd ('2026-01-15 22:43:29.1234567') or timeline-style
    ('2026-01-15T22:43:29Z') timestamps into an aware UTC datetime.
    Returns None if the value cannot be parsed."""
    if not value:
        return None
    v = str(value).strip()
    if v.endswith(("Z", "z")):
        v = v[:-1] + "+00:00"
    if " " in v and "T" not in v:
        v = v.replace(" ", "T", 1)
    m = re.match(r"^(.*?\.)(\d+)([+-]\d{2}:?\d{2})?$", v)
    if m:
        v = m.group(1) + m.group(2)[:6] + (m.group(3) or "")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def parse_bound(value, is_end):
    v = value.strip()
    date_only = re.fullmatch(r"\d{4}-\d{2}-\d{2}", v)
    dt = parse_timestamp(v + "T00:00:00" if date_only else v)
    if dt is None:
        raise SystemExit(f"Could not parse date/time: {value!r} "
                         "(expected YYYY-MM-DD or ISO timestamp)")
    if date_only and is_end:
        dt += timedelta(days=1) - timedelta(microseconds=1)
    return dt

def main():
    parser = argparse.ArgumentParser(description="Search EvtxECmd JSONL output")
    parser.add_argument("file", help="EvtxECmd JSON/JSONL file")
    parser.add_argument("terms", nargs="+", help="Search terms or regex")
    parser.add_argument("--regex", action="store_true", help="Treat terms as regex")
    parser.add_argument("--event-id", help="Only include this Event ID")
    parser.add_argument("--provider", help="Only include provider containing this text")
    parser.add_argument("--channel", help="Only include channel containing this text")
    parser.add_argument("--limit", type=int, default=0, help="Stop after N matches")
    parser.add_argument("--csv-out", help="Write matching events to HOSTNAME timeline CSV")
    parser.add_argument("--start", help='Only include events at/after this time, '
                        'e.g. "2026-01-15" or "2026-01-15T22:43:00Z"')
    parser.add_argument("--end", help='Only include events at/before this time '
                        '(date-only value is inclusive of the whole day)')
    args = parser.parse_args()

    start_dt = parse_bound(args.start, is_end=False) if args.start else None
    end_dt = parse_bound(args.end, is_end=True) if args.end else None
    if start_dt and end_dt and start_dt > end_dt:
        raise SystemExit("--start is after --end")

    patterns = [
        re.compile(t if args.regex else re.escape(t), re.I)
        for t in args.terms
    ]

    csv_file = None
    writer = None
    if args.csv_out:
        csv_file = open(args.csv_out, "w", newline="", encoding="utf-8-sig")
        writer = csv.DictWriter(csv_file, fieldnames=HEADERS)
        writer.writeheader()

    count = 0
    path = Path(args.file)

    with path.open("r", encoding="utf-8-sig", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue

            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue

            timestamp, provider, channel, event_id, computer, record, user = get_meta(obj)

            if start_dt or end_dt:
                event_dt = parse_timestamp(timestamp)
                if event_dt is None:
                    continue
                if start_dt and event_dt < start_dt:
                    continue
                if end_dt and event_dt > end_dt:
                    continue

            if args.event_id and event_id != args.event_id:
                continue
            if args.provider and args.provider.lower() not in provider.lower():
                continue
            if args.channel and args.channel.lower() not in channel.lower():
                continue

            text = "\n".join(flatten(obj))
            if not all(p.search(text) for p in patterns):
                continue

            count += 1
            source = f"{channel} | {provider} | Event ID {event_id}"
            activity = f"Matched search term(s): {', '.join(args.terms)}"
            details = event_data_text(obj)
            if not details:
                details = text.replace("\r", " ").replace("\n", " ")

            if writer:
                writer.writerow({
                    "Status/Tag": "TBD",
                    "System Name": computer,
                    "Date/Time (UTC)": timestamp,
                    "Evidence Source": source,
                    "Activity Description": activity,
                    "Details/Comments": details,
                    "User": user,
                })

            print("=" * 100)
            print(f"{timestamp} | EventID {event_id} | {provider} | {channel} | {computer} | Record {record}")
            print(f"Line: {line_no}")
            print("-" * 100)

            for p in patterns:
                m = p.search(text)
                if m:
                    start = max(m.start() - 160, 0)
                    end = min(m.end() + 240, len(text))
                    snippet = text[start:end].replace("\r", "\\r").replace("\n", " | ")
                    print(snippet)

            if args.limit and count >= args.limit:
                break

    if csv_file:
        csv_file.close()

    print(f"\nMatches: {count}")
    if args.csv_out:
        print(f"CSV written: {args.csv_out}")

if __name__ == "__main__":
    main()
