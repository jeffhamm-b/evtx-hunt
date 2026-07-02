#!/usr/bin/env python3

import argparse
import csv
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

HUNTS_DIR = Path(__file__).resolve().parent / "hunts"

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
    system = obj.get("Event", {}).get("System", {})

    provider = system.get("Provider", {}).get("@Name", "")
    event_id = system.get("EventID", "")
    if isinstance(event_id, dict):
        event_id = event_id.get("#text", "")

    timestamp = system.get("TimeCreated", {}).get("@SystemTime", "")
    channel = system.get("Channel", "")
    computer = system.get("Computer", "")
    record = system.get("EventRecordID", "")

    user = ""
    security = system.get("Security")
    if isinstance(security, dict):
        user = security.get("@UserID", "") or ""

    return {
        "timestamp": timestamp,
        "provider": provider,
        "event_id": str(event_id),
        "channel": channel,
        "computer": computer,
        "record": str(record),
        "user": user,
    }

def event_text(obj):
    return "\n".join(flatten(obj))

def event_details(obj):
    event_data = obj.get("Event", {}).get("EventData", {})
    details = " | ".join(flatten(event_data))
    if not details:
        details = " | ".join(flatten(obj))
    return details.replace("\r", " ").replace("\n", " ")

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
    # EvtxECmd emits 7-digit fractional seconds; Python accepts at most 6.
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
    """Parse a --start/--end value. Date-only values cover the whole day:
    --start 2026-01-15 means >= 2026-01-15T00:00:00Z and
    --end 2026-01-16 means <= 2026-01-16T23:59:59.999999Z (inclusive)."""
    v = value.strip()
    date_only = re.fullmatch(r"\d{4}-\d{2}-\d{2}", v)
    dt = parse_timestamp(v + "T00:00:00" if date_only else v)
    if dt is None:
        raise SystemExit(f"Could not parse date/time: {value!r} "
                         "(expected YYYY-MM-DD or ISO timestamp)")
    if date_only and is_end:
        dt += timedelta(days=1) - timedelta(microseconds=1)
    return dt

def eventdata_fields(obj):
    """Yield (field_name, value) pairs from Event.EventData, handling both
    plain key/value dicts and Data=[{"@Name": ..., "#text": ...}] style."""
    def walk(node, name=""):
        if isinstance(node, dict):
            if "@Name" in node:
                yield (str(node["@Name"]), str(node.get("#text", "")))
                return
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    yield from walk(v, k)
                elif v is not None:
                    yield (str(k), str(v))
        elif isinstance(node, list):
            for item in node:
                yield from walk(item, name)
    yield from walk(obj.get("Event", {}).get("EventData", {}))

def process_field_values(obj):
    """Values of EventData fields that look like process/image paths."""
    return [v for k, v in eventdata_fields(obj)
            if re.search(r"process|image", k, re.I)]

def load_hunt(hunt_name):
    hunt_path = HUNTS_DIR / f"{hunt_name}.json"
    if not hunt_path.exists():
        available = ", ".join(sorted(p.stem for p in HUNTS_DIR.glob("*.json")))
        raise SystemExit(f"Hunt not found: {hunt_path}\nAvailable hunts: {available}")
    try:
        return json.loads(hunt_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise SystemExit(f"Invalid JSON in {hunt_path}: {e}")

def expand_hunts(hunt_name, _visited=None):
    if _visited is None:
        _visited = set()
    if hunt_name in _visited:
        return []
    _visited.add(hunt_name)

    hunt = load_hunt(hunt_name)

    if "include" not in hunt:
        return [(hunt_name, hunt)]

    expanded = []
    for child in hunt["include"]:
        expanded.extend(expand_hunts(child, _visited))
    return expanded

def excluded(meta, text, obj, hunt):
    """Return True if the event is excluded by exclude_* filters."""
    for term in hunt.get("exclude_terms", []):
        if re.search(re.escape(term), text, re.I):
            return True

    provider_lower = meta["provider"].lower()
    if any(p.lower() in provider_lower for p in hunt.get("exclude_providers", [])):
        return True

    channel_lower = meta["channel"].lower()
    if any(c.lower() in channel_lower for c in hunt.get("exclude_channels", [])):
        return True

    exclude_processes = hunt.get("exclude_processes", [])
    if exclude_processes:
        proc_values = [v.lower() for v in process_field_values(obj)]
        for excl in exclude_processes:
            if any(excl.lower() in v for v in proc_values):
                return True

    return False

def event_matches(meta, text, obj, hunt):
    if excluded(meta, text, obj, hunt):
        return False

    channels = [x.lower() for x in hunt.get("channels", [])]
    if channels and not any(c in meta["channel"].lower() for c in channels):
        return False

    # Provider-specific event IDs. A (provider, event_id) pair match is a
    # self-sufficient positive match: Event IDs are only unique per provider,
    # so global terms are not required for these.
    provider_event_ids = hunt.get("provider_event_ids", {})
    if provider_event_ids:
        for prov, ids in provider_event_ids.items():
            if prov.lower() == meta["provider"].lower() and \
                    meta["event_id"] in [str(x) for x in ids]:
                return True

    event_ids = [str(x) for x in hunt.get("event_ids", [])]
    providers = [x.lower() for x in hunt.get("providers", [])]
    terms = hunt.get("terms", [])

    if not (event_ids or providers or terms):
        # Hunt defines only provider_event_ids (and none matched above),
        # or only channels/excludes.
        return not provider_event_ids

    if event_ids and meta["event_id"] not in event_ids:
        return False

    if providers and not any(p in meta["provider"].lower() for p in providers):
        return False

    if terms:
        return any(re.search(re.escape(term), text, re.I) for term in terms)

    return True

def activity_description(meta, hunt):
    activity_map = hunt.get("activity_map", {})
    return activity_map.get(
        meta["event_id"],
        hunt.get("activity", hunt.get("name", "Hunt match"))
    )

def safe_name(name):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name.strip())

def main():
    parser = argparse.ArgumentParser(description="Run EVTX JSONL hunt definitions")
    parser.add_argument("hunt", help="Hunt name, e.g. credential_access or investigation")
    parser.add_argument("input", nargs="?", help="EvtxECmd JSON/JSONL file")
    parser.add_argument("--outdir", help="Output directory")
    parser.add_argument("--out", help="Output CSV path")
    parser.add_argument("--json-out", help="Output matching raw JSONL path")
    parser.add_argument("--summary-out", help="Output summary text path")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--start", help='Only include events at/after this time, '
                        'e.g. "2026-01-15" or "2026-01-15T22:43:00Z"')
    parser.add_argument("--end", help='Only include events at/before this time '
                        '(date-only value is inclusive of the whole day)')
    parser.add_argument("--contains", action="append", default=[],
                        metavar="TEXT", help="Post-filter: only keep matches whose "
                        "event text contains TEXT (case-insensitive; repeatable, "
                        "all must match)")
    parser.add_argument("--contains-any", action="append", default=[],
                        metavar="TEXT", help="Post-filter: only keep matches whose "
                        "event text contains at least one TEXT (case-insensitive; "
                        "repeatable, OR semantics — for IOC lists)")
    args = parser.parse_args()

    if not args.input:
        args.input = input("Input EvtxECmd JSON/JSONL file: ").strip()

    if not args.input:
        raise SystemExit("No input file provided.")

    input_path = Path(args.input).expanduser()
    if not input_path.is_file():
        raise SystemExit(f"Input file not found: {input_path}")
    args.input = str(input_path)

    if not args.outdir:
        args.outdir = input("Output directory [./output]: ").strip() or "./output"

    start_dt = parse_bound(args.start, is_end=False) if args.start else None
    end_dt = parse_bound(args.end, is_end=True) if args.end else None
    if start_dt and end_dt and start_dt > end_dt:
        raise SystemExit("--start is after --end")

    contains_lower = [c.lower() for c in args.contains]
    contains_any_lower = [c.lower() for c in args.contains_any]

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    hunt_name = safe_name(args.hunt)

    csv_output = args.out or str(outdir / f"{hunt_name}_results.csv")
    json_output = args.json_out or str(outdir / f"{hunt_name}_results.jsonl")
    summary_output = args.summary_out or str(outdir / f"{hunt_name}_summary.txt")

    hunts = expand_hunts(args.hunt)

    seen = set()
    rows = []
    raw_events = []

    event_id_counts = Counter()
    provider_counts = Counter()
    channel_counts = Counter()
    hunt_counts = Counter()

    records_scanned = 0
    parse_errors = 0
    matches_before_dedupe = 0
    unparsed_ts_skipped = 0

    # Per-channel coverage over ALL records in the source (independent of the
    # date window), so the summary reveals rolled-over / short-retention logs.
    channel_first = {}
    channel_last = {}
    channel_total = Counter()

    with open(args.input, "r", encoding="utf-8-sig", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            raw_line = line.rstrip("\n")
            line = line.strip()
            if not line:
                continue

            records_scanned += 1

            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                parse_errors += 1
                continue

            meta = get_meta(obj)
            text = event_text(obj)

            # Source coverage bookkeeping (before any filtering).
            ch = meta["channel"] or "(no channel)"
            channel_total[ch] += 1
            cov_dt = parse_timestamp(meta["timestamp"])
            if cov_dt is not None:
                if ch not in channel_first or cov_dt < channel_first[ch]:
                    channel_first[ch] = cov_dt
                if ch not in channel_last or cov_dt > channel_last[ch]:
                    channel_last[ch] = cov_dt

            if start_dt or end_dt:
                event_dt = parse_timestamp(meta["timestamp"])
                if event_dt is None:
                    unparsed_ts_skipped += 1
                    continue
                if start_dt and event_dt < start_dt:
                    continue
                if end_dt and event_dt > end_dt:
                    continue

            matched_hunts = []
            matched_activity = None

            for child_name, hunt in hunts:
                if event_matches(meta, text, obj, hunt):
                    matched_hunts.append(child_name)
                    if matched_activity is None:
                        matched_activity = activity_description(meta, hunt)

            if not matched_hunts:
                continue

            if contains_lower or contains_any_lower:
                text_lower = text.lower()
                if contains_lower and \
                        not all(c in text_lower for c in contains_lower):
                    continue
                if contains_any_lower and \
                        not any(c in text_lower for c in contains_any_lower):
                    continue

            matches_before_dedupe += 1

            key = (
                meta["timestamp"],
                meta["provider"],
                meta["channel"],
                meta["event_id"],
                meta["record"],
            )

            if key in seen:
                continue

            seen.add(key)

            event_id_counts[meta["event_id"]] += 1
            provider_counts[meta["provider"]] += 1
            channel_counts[meta["channel"]] += 1
            for child_name in matched_hunts:
                hunt_counts[child_name] += 1

            raw_events.append(raw_line)

            source = f'{meta["channel"]} | {meta["provider"]} | Event ID {meta["event_id"]}'

            details = event_details(obj)
            activity = (f"{matched_activity or 'Hunt match'}\n\n"
                        f"Hunts: {', '.join(matched_hunts)}")

            rows.append({
                "Status/Tag": "TBD",
                "System Name": meta["computer"],
                "Date/Time (UTC)": meta["timestamp"],
                "Evidence Source": source,
                "Activity Description": activity,
                "Details/Comments": details,
                "User": meta["user"],
            })

            if args.limit and len(rows) >= args.limit:
                break

    def sort_key(row):
        dt = parse_timestamp(row["Date/Time (UTC)"])
        # Unparseable timestamps sort last, by raw string.
        return (0, dt, "") if dt else (1, datetime.max.replace(tzinfo=timezone.utc),
                                       row["Date/Time (UTC)"])

    rows.sort(key=sort_key)

    with open(csv_output, "w", newline="", encoding="utf-8-sig") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=HEADERS)
        writer.writeheader()
        writer.writerows(rows)

    with open(json_output, "w", encoding="utf-8") as jf:
        for event in raw_events:
            jf.write(event + "\n")

    duplicates_suppressed = matches_before_dedupe - len(rows)

    with open(summary_output, "w", encoding="utf-8") as sf:
        top_hunt = load_hunt(args.hunt)
        sf.write(f"Hunt: {top_hunt.get('name', args.hunt)}\n")
        sf.write(f"Description: {top_hunt.get('description', '')}\n")
        sf.write(f"Included hunts: {', '.join(name for name, _ in hunts)}\n")
        sf.write(f"Input: {args.input}\n")
        if start_dt or end_dt:
            window_start = start_dt.isoformat() if start_dt else "(beginning)"
            window_end = end_dt.isoformat() if end_dt else "(end)"
            sf.write(f"Date window (UTC): {window_start} to {window_end}\n")
            if unparsed_ts_skipped:
                sf.write(f"Events skipped (unparseable timestamp): "
                         f"{unparsed_ts_skipped}\n")
        if args.contains:
            sf.write(f"Contains filter (all): {', '.join(args.contains)}\n")
        if args.contains_any:
            sf.write(f"Contains filter (any): {', '.join(args.contains_any)}\n")
        sf.write(f"Total records scanned: {records_scanned}\n")
        if parse_errors:
            sf.write(f"Lines skipped (JSON parse errors): {parse_errors}\n")
        sf.write(f"Total matches before dedupe: {matches_before_dedupe}\n")
        sf.write(f"Total matches after dedupe: {len(rows)}\n")
        sf.write(f"Duplicates suppressed: {duplicates_suppressed}\n\n")

        sf.write("Matches by Hunt\n")
        for name, count in hunt_counts.most_common():
            sf.write(f"{name}\t{count}\n")

        sf.write("\nEvent IDs\n")
        for event_id, count in event_id_counts.most_common():
            sf.write(f"{event_id}\t{count}\n")

        sf.write("\nProviders\n")
        for provider, count in provider_counts.most_common():
            sf.write(f"{provider}\t{count}\n")

        sf.write("\nChannels (matched)\n")
        for channel, count in channel_counts.most_common():
            sf.write(f"{channel}\t{count}\n")

        # Source coverage: every channel present in the input and the time span
        # it covers. Use this to spot rolled-over or short-retention logs BEFORE
        # trusting a hunt's results. A channel whose window does not overlap the
        # period of interest cannot answer questions about it.
        sf.write("\nSource coverage (all records, before filtering)\n")
        sf.write("Channel\tEvents\tFirst seen (UTC)\tLast seen (UTC)\tSpan\n")
        for channel, count in channel_total.most_common():
            first = channel_first.get(channel)
            last = channel_last.get(channel)
            if first and last:
                span = last - first
                fs, ls = first.strftime("%Y-%m-%d %H:%M:%S"), last.strftime("%Y-%m-%d %H:%M:%S")
                span_str = f"{span.days}d {span.seconds // 3600}h {(span.seconds % 3600) // 60}m"
            else:
                fs = ls = span_str = "(no parseable timestamp)"
            sf.write(f"{channel}\t{count}\t{fs}\t{ls}\t{span_str}\n")

    print(f"Hunt: {load_hunt(args.hunt).get('name', args.hunt)}")
    print(f"Included hunts: {', '.join(name for name, _ in hunts)}")
    if start_dt or end_dt:
        print(f"Date window (UTC): "
              f"{start_dt.isoformat() if start_dt else '(beginning)'} to "
              f"{end_dt.isoformat() if end_dt else '(end)'}")
    print(f"Records scanned: {records_scanned}")
    print(f"Matches: {len(rows)} ({duplicates_suppressed} duplicates suppressed)")
    print(f"CSV: {csv_output}")
    print(f"JSONL: {json_output}")
    print(f"Summary: {summary_output}")

if __name__ == "__main__":
    main()
