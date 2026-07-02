# evtx-hunt

[![tests](https://github.com/jeffhamm-b/evtx-hunt/actions/workflows/tests.yml/badge.svg)](https://github.com/jeffhamm-b/evtx-hunt/actions/workflows/tests.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A lightweight DFIR hunting framework for [EvtxECmd](https://github.com/EricZimmerman/evtx) JSON output.

Point it at EvtxECmd JSONL, run a hunt, get three things back: an analyst timeline CSV, the original matching events as JSONL, and a summary of what was scanned and matched. The engine is a single standard-library Python file. Investigative capability lives in JSON hunt definitions — adding a hunt requires no Python changes.

Design principles:

- **Preserve provenance.** Original events are kept verbatim. Every CSV row records its channel, provider, and Event ID, plus which hunts matched it.
- **Don't classify.** The engine never decides what is malicious. Hunts intentionally over-collect; review and tagging are analyst decisions.
- **Stay auditable.** Standard library only, no dependencies, readable in one sitting. Runs anywhere Python 3.9+ runs (macOS, Linux, Windows).

---

## Quick Start

```bash
git clone <repo-url>
cd evtx-hunt

# Try it on the bundled synthetic sample
./hunt.py rdp examples/sample_events.jsonl --outdir /tmp/demo
cat /tmp/demo/rdp_summary.txt

# Run the tests
python3 tests/test_hunt.py
```

Input is EvtxECmd JSON output: one JSON object per line (JSONL/NDJSON).

---

## Recommended Workflow

The pattern that saves the most time: **hunt broad once for provenance, then hunt again filtered to your IOCs for review.** The IOC pass is what you actually read; the full pass is what you cite.

### 1. Stage the logs, then parse with EvtxECmd

Stage a deliberate set of EVTX files rather than parsing blindly — the staged folder documents exactly what was in scope. `examples/stage_and_parse.bat` stages a tier-1 set (Security, System, Application, Defender, SMB, WMI, WinRM, PowerShell, TaskScheduler, NTLM, and the full RDP/TerminalServices family) and runs:

```
EvtxECmd.exe -d .\staged_evtx --json .\parsed --jsonf case_export_tier1_full.json --fj --met true
```

Hunts can only find what you stage. Inbound RDP evidence lives in `TerminalServices-RemoteConnectionManager%4Operational` and `TerminalServices-LocalSessionManager%4Operational` — easy to miss and absent from many collection profiles.

### 2. Sanity-check coverage before hunting

Run a broad first hunt and read the summary before trusting any results:

```bash
./hunt.py investigation case_export.json --outdir case/full
cat case/full/investigation_summary.txt
```

Check two things: the **channel counts** (are the logs you staged actually represented?) and the **time range** (high-volume channels, especially Security, roll over fast — a Security log that only covers the last 20 minutes cannot answer questions about last month). Finding a coverage gap now costs minutes; finding it after review costs the review.

### 3. Full pass — provenance

Run the hunts relevant to your investigation unfiltered into a `full/` directory and keep everything. These are your complete, reproducible result sets: when a finding is questioned later, the full outputs show what else was and wasn't present.

```bash
for h in investigation rdp authentication persistence scheduled_tasks; do
  ./hunt.py $h case_export.json --outdir case/full
done
```

### 4. IOC pass — review

Re-run filtered to your case IOCs with `--contains-any` (OR semantics) and a date window. This typically cuts thousands of rows down to a few hundred reviewable ones:

```bash
IOC='--contains-any 192.0.2.10 --contains-any baduser --contains-any psexec --contains-any lsass'
for h in investigation rdp authentication persistence scheduled_tasks; do
  ./hunt.py $h case_export.json --outdir case/ioc --start 2026-01-10 $IOC
done
```

IOC list tips, learned the hard way:

- **Prefer specific substrings.** `cmd.exe` not `cmd`; skip terms like `find` that substring-match everything. Matching is case-insensitive substring — the shortest form covers its variants (`rundll32` covers `rundll32.exe`).
- **Event IDs are not text IOCs.** Don't put `4688` in `--contains-any` — it will match record numbers and hex strings. Put case Event IDs in a copy of `hunts/ioc_event_ids.json` and run that as a hunt, filtered by your text IOCs to control volume.
- **Machine account names** (`HOST$`) appear in a huge share of that host's own Security events. Keep them, but expect them to filter loosely.
- Every summary records the exact filter and window used — the IOC pass stays reproducible.

### 5. Review and tag

Import the IOC-pass CSVs into your timeline workbook. Every row arrives as `TBD` with full provenance (channel, provider, Event ID, matching hunts) — tagging is deliberately the analyst's job, not the tool's. Pull surrounding context for anything interesting from the `full/` pass or with `evtx_json_search.py`.

---

## hunt.py — the hunt engine

### Running hunts

Interactive (prompts for input file and output directory):

```bash
./hunt.py credential_access
```

Non-interactive:

```bash
./hunt.py credential_access "<input.json>" --outdir <output_dir>
```

### Date/time filtering

Restrict a hunt to a window with `--start` / `--end`. Applied before the CSV, JSONL, and summary are written.

```bash
./hunt.py rdp <input.json> --outdir <output_dir> --start "2026-01-15" --end "2026-01-16"
./hunt.py rdp <input.json> --outdir <output_dir> --start "2026-01-15T22:43:00Z"
```

Date-only values cover the whole day (`--end "2026-01-16"` is inclusive of 2026-01-16). Both EvtxECmd timestamps (`2026-01-15 22:43:29.1234567`) and ISO/timeline timestamps (`2026-01-15T22:43:29Z`) are handled; timestamps without a timezone are treated as UTC. When a window is active, events with unparseable timestamps are skipped and counted in the summary.

### Post-filtering matches

Trim results by substring after hunt logic runs (case-insensitive):

```bash
# --contains: all values must match (AND)
./hunt.py smb <input.json> --outdir <output_dir> --contains "192.0.2.10" --contains "ADMIN$"

# --contains-any: at least one value must match (OR) — built for IOC lists
./hunt.py lateral_movement <input.json> --outdir <output_dir> \
  --contains-any "192.0.2.10" --contains-any "evilhost" --contains-any "baduser"
```

### Output

Each run produces three files in the output directory:

**`<hunt>_results.csv`** — timeline CSV ready for an analyst workbook:

```
Status/Tag, System Name, Date/Time (UTC), Evidence Source, Activity Description, Details/Comments, User
```

`Status/Tag` defaults to `TBD` — tagging is the analyst's job. The Activity column carries a `Hunts: ...` provenance line under the activity text. Rows are sorted chronologically; commas, quotes, pipes, and line breaks in event data are preserved safely.

**`<hunt>_results.jsonl`** — the original matching events, verbatim.

**`<hunt>_summary.txt`** — input file, date window, records scanned, JSON parse errors, matches before/after dedupe, duplicates suppressed, counts by hunt/Event ID/provider/channel, and a **source coverage** table showing every channel present in the input with its event count and first/last-seen timestamps. Read the coverage table before trusting results — it reveals rolled-over or short-retention logs (e.g. a Security channel that only covers the last 20 minutes cannot answer questions about last month).

---

## Included hunts

| Hunt | Focus |
|---|---|
| `investigation` | Meta-hunt: first-pass triage (credential_access, lateral_movement, smb, services) |
| `credential_access` | LSASS access, MiniDump, credential dumping, Defender detections |
| `lateral_movement` | PsExec, PAExec, WinRM, WMI, remote services, admin shares |
| `smb` | SMB/NTLM authentication, failed logons, share access |
| `authentication` | Logons, explicit credentials, special privileges, NTLM |
| `services` | Service installation and Service Control Manager events |
| `rdp` | Inbound RDP: 1149 auth, session create/disconnect/reconnect (21/24/25) |
| `rdp_deep` | Broader RDP session management activity |
| `defender` | Microsoft Defender detections, remediations, config changes |
| `powershell` | EncodedCommand, script block logging, download cradles |
| `persistence` | Run keys, WMI event consumers, IFEO, service persistence |
| `scheduled_tasks` | Task registration, modification, deletion, execution |
| `wmi` | Remote WMI and permanent event consumers |
| `winrm` | PowerShell Remoting and WSMan activity |
| `firewall` | WFP allowed/blocked connections, rule changes |
| `ioc_event_ids` | Template: per-case Event ID list, meant for use with `--contains-any` |

`powershell` and `scheduled_tasks` are intentionally excluded from `investigation` — those channels are noisy on healthy systems.

**Staging tip:** hunts can only find what EvtxECmd parsed. For RDP coverage, make sure your collection stages `Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx` and `Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx`. Check the summary's channel counts to confirm expected logs are present — and check the covered time range, since high-volume channels (especially Security) may have rolled over.

---

## Writing hunts

Create `hunts/myhunt.json` (resolved relative to `hunt.py`, so runs work from any directory) and run `./hunt.py myhunt`.

### Positive criteria

AND-ed together; `terms` is any-of:

```
name           Display name
description    Shown in summary
activity       Default Activity Description
activity_map   Event ID -> Activity Description
event_ids      Only these Event IDs
providers      Provider name contains any of these (case-insensitive)
channels       Channel name contains any of these (case-insensitive)
terms          Event text contains any of these (case-insensitive)
```

### Provider-specific Event IDs

Event IDs are only unique per provider — 21 means something different in every log. Pair them:

```json
"provider_event_ids": {
  "Microsoft-Windows-TerminalServices-RemoteConnectionManager": ["1149"],
  "Microsoft-Windows-TerminalServices-LocalSessionManager": ["21", "24", "25"]
}
```

Provider names match exactly (case-insensitive). A matching pair is a self-sufficient positive match — `terms` are not required for it. Global `event_ids`/`providers`/`terms` in the same hunt act as an additional OR branch. `channels` and `exclude_*` filters still apply.

### Exclude filters

Applied first; any hit drops the event for that hunt:

```
exclude_terms       Drop if event text contains any of these
exclude_providers   Drop if provider name contains any of these
exclude_channels    Drop if channel name contains any of these
exclude_processes   Drop if any EventData process/image field
                    (ProcessName, CallerProcessName, Image, ...) contains any of these
```

Example — `credential_access` ships with known EDR/AV lsass access excluded:

```json
"exclude_processes": ["MsMpEng.exe", "CSFalconService.exe"]
```

Keep exclusion lists tight. Excluding EDR binaries is reasonable; excluding dual-use tools like `taskmgr.exe` (which attackers use to dump lsass) hides evidence. Exclusions are per-hunt tuning decisions the analyst owns.

### Meta-hunts

A hunt with an `include` list runs the listed hunts and merges/dedupes results:

```json
{
  "name": "Investigation Triage",
  "include": ["credential_access", "lateral_movement", "smb", "services"]
}
```

Nested includes are supported; cycles are ignored. Events matching multiple hunts appear once, with all matching hunts noted in the Activity column.

---

## evtx_json_search.py — quick manual search

For exploratory searching before (or instead of) a full hunt:

```bash
./evtx_json_search.py "<input.json>" lsass
./evtx_json_search.py "<input.json>" 192.0.2.10
./evtx_json_search.py "<input.json>" "Invoke-.*" --regex
./evtx_json_search.py "<input.json>" service --event-id 7045
./evtx_json_search.py "<input.json>" lsass --provider Defender --limit 20
./evtx_json_search.py "<input.json>" lsass --start "2026-01-15" --end "2026-01-16"
./evtx_json_search.py "<input.json>" lsass --csv-out lsass.csv
```

Prints matched events with context snippets; `--csv-out` writes the same timeline CSV format as hunt.py. Use it for quick exploration before committing to a hunt, or to pull full context on a single indicator during review.

---

## Demo

`examples/demo/` contains a full walkthrough of how an analyst processes this
data — a deterministic synthetic incident (RDP intrusion → PsExec → LSASS dump
→ Defender detection) and a narrated [DEMO.md](examples/demo/DEMO.md) that
follows the real decision loop: check coverage, look broad, pivot on
indicators (and on time when indicators don't propagate), assemble the
cross-channel timeline, then map to ATT&CK last. Generate the data and follow
along:

```bash
cd examples/demo
python3 make_demo_data.py > demo_events.jsonl
```

## Contributing

Hunt definitions are the easiest contribution — if you've built a hunt JSON for a log source not covered here (Kerberos, AppLocker, DNS, USB, MSI, Exchange...), open a PR. Keep hunts generic: no case-specific IOCs, and document noisy Event IDs in the `description`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide.

## License

MIT — see [LICENSE](LICENSE).
