# Demo: how an analyst actually processes this data

This walkthrough runs a small synthetic incident end to end. It follows the
decisions an analyst makes at a keyboard — not a fixed checklist. The point is
to show the *loop*: look, notice something, pivot on it, look again.

Everything here is reproducible. The data is generated deterministically, so
the counts and timestamps below match what you'll see.

```bash
cd examples/demo
python3 make_demo_data.py > demo_events.jsonl        # 201 events + 1 bad line
```

The scenario, which the analyst does **not** know going in: someone logged in
over RDP, ran PsExec, and tried to dump LSASS on `SRV-APP01`. Defender caught
the dump. We reconstruct that from the logs.

Throughout, run commands from the repo root and point at
`examples/demo/demo_events.jsonl`.

---

## Beat 1 — "What do I actually have?"

Before hunting for evil, find out whether the evidence can even answer your
questions. Run a broad hunt and read the *summary*, not the hits.

```bash
./hunt.py investigation examples/demo/demo_events.jsonl --outdir demo_out/full
```

Open `demo_out/full/investigation_summary.txt` and look at the coverage table:

```
Source coverage (all records, before filtering)
Channel                                    Events  First seen           Last seen            Span
System                                     99      2026-01-13 00:05:00  2026-01-15 22:42:05  2d 22h 37m
Security                                   60      2026-01-16 03:15:00  2026-01-16 03:34:40  0d 0h 19m
Windows PowerShell                         30      2026-01-13 08:12:00  2026-01-15 16:12:30  2d 8h 0m
Microsoft-Windows-Windows Defender/Oper... 5       2026-01-13 02:00:00  2026-01-15 22:42:30  2d 20h 42m
...
```

Stop on the **Security** row. It holds 60 events spanning **19 minutes** on
January 16 — the log rolled over. If the incident happened before 03:15 on the
16th, the Security channel (4624/4625/4688/4648...) **cannot see it**. Most of
the questions a triage checklist would ask of Security are unanswerable here.

No ATT&CK technique describes "your primary log rolled over," yet this is the
single most important fact so far. It changes what the rest of the
investigation can rely on, and it's a finding worth reporting on its own —
often it means going back for a VSS copy or forwarded events.

Takeaway: **coverage first.** A hunt can only find what was collected and
retained.

---

## Beat 2 — The broad pass is too broad

The channels that *did* survive are System, the RDP/TerminalServices family,
Defender Operational, TaskScheduler. Start broad on RDP, since inbound remote
access is a common entry point:

```bash
./hunt.py rdp examples/demo/demo_events.jsonl --outdir demo_out/full
```

Four rows. Small here, but the shape is what matters — in a real export this is
where you're staring at thousands. Read them:

```
2026-01-13 14:02:00 | Successful RDP authentication | admin_jdoe  | 198.51.100.20
2026-01-13 14:02:30 | New RDP session created       | admin_jdoe  | 198.51.100.20
2026-01-15 22:40:00 | Successful RDP authentication | svc_deploy  | 192.0.2.77
2026-01-15 22:40:06 | New RDP session created       | svc_deploy  | 192.0.2.77
```

Two things stand out. An internal admin from `198.51.100.20` on the 13th looks
routine. But `svc_deploy` — a *service* account — logging in interactively over
RDP from `192.0.2.77` is odd: service accounts don't usually sit at RDP
sessions. That's your thread. Pull it.

---

## Beat 3 — The pivot loop

You don't classify that event yet. You pivot on its indicators and see what
they connect to. The suspicious IP becomes a filter:

```bash
./hunt.py rdp examples/demo/demo_events.jsonl --outdir demo_out/pivot \
  --contains-any "192.0.2.77"
```

Two rows, both tied to the account **`svc_deploy`** at **22:40:00** on Jan 15.
Now you have three linked indicators — an IP, an account, and a *time anchor*.
The time anchor turns out to matter more than either string, because of what
happens next.

You'd naturally try filtering everything by the account:

```bash
./hunt.py services examples/demo/demo_events.jsonl --outdir demo_out/pivot \
  --contains-any "svc_deploy"
```

**Zero rows.** This is the lesson most tooling hides: the service-install events
that follow the intrusion don't *contain* the account name — a PsExec service
runs as `LocalSystem`, so string-matching the compromised account misses them
entirely. Indicators don't propagate cleanly across event types.

So you pivot on **time** instead of string. Look at everything on the host in
the five minutes after the anchor:

```bash
for h in rdp services defender scheduled_tasks; do
  ./hunt.py $h examples/demo/demo_events.jsonl --outdir demo_out/window \
    --start "2026-01-15T22:40:00Z" --end "2026-01-15T22:45:00Z"
done
```

Now the picture fills in. And note the one event that carries the whole story
but matches no credential/lateral-movement hunt at all — the service *state
change*:

```bash
./evtx_json_search.py examples/demo/demo_events.jsonl "PSEXESVC"
```

```
Service Control Manager | 7036 | 2026-01-15 22:41:22 | System | ... | param1 | PSEXESVC | param2 | running
```

Event ID 7036 ("a service entered the running state") is pure noise 99% of the
time — the demo data has dozens of routine ones. But *this* 7036, named
`PSEXESVC`, seconds after an anomalous RDP login, is proof of remote execution.
No signature flags it. No single ATT&CK technique owns it. You found it by
correlation, not classification.

---

## Beat 4 — Assemble the timeline

Merge the time-windowed results and the sequence tells itself:

| Time (UTC) | Event | What it means |
|---|---|---|
| 22:40:00 | RDP auth, `svc_deploy` from `192.0.2.77` | Initial access |
| 22:40:06 | RDP session created | Interactive foothold |
| 22:41:20 | Service `PSEXESVC` installed (7045) | PsExec staged |
| 22:41:22 | `PSEXESVC` running (7036) | Remote execution confirmed |
| 22:42:05 | Service `kQrtZ` installed — `comsvcs.dll MiniDump` on `lsass.exe` | Credential dumping attempt |
| 22:42:10 | Defender: `VirTool:Win32/DumpLsassProc.C` detected | Caught |
| 22:42:30 | Defender: threat remediated | Contained |

The narrative lives in the **sequence across channels** — RDP → System →
Defender — not in any one categorized event. Six events across three logs,
ninety seconds, one story. The `full/` outputs stay on disk as provenance: when
someone later asks "what else was running then," you have the complete,
unfiltered result set to answer from.

---

## Beat 5 — Map to ATT&CK last, for the report

Only now, with a confirmed timeline, is technique tagging useful — as a
*communication* layer for the report and for correlating across cases. Working
in the Status/Tag column of the CSV:

| Time | Event | Technique |
|---|---|---|
| 22:40 | RDP from external IP | T1078 Valid Accounts / T1021.001 RDP |
| 22:41 | PsExec service | T1569.002 Service Execution / T1570 Lateral Tool Transfer |
| 22:42 | `comsvcs.dll MiniDump` of lsass | T1003.001 LSASS Memory + T1059.003 Windows Command Shell + T1543.003 Create/Modify Service |

Two things this makes obvious:

- **One event, many techniques.** The single `comsvcs` service line is
  simultaneously credential access, execution, and persistence. Leading with a
  technique taxonomy would have forced you to file it under one and move on.
- **The pivotal event maps to nothing.** The 7036 `PSEXESVC` running — the event
  that confirmed remote execution — has no clean technique of its own. If the
  workflow *starts* from ATT&CK groupings, that event is invisible; the case is
  built on it anyway.

ATT&CK is an excellent way to *describe* an investigation once you understand
it. It is not how you *conduct* one. The order is: coverage → broad look →
pivot loop → timeline → then map.

---

## Recap: the loop, not the checklist

1. **Coverage first** — can the evidence answer the question? (Rolled-over
   Security log.)
2. **Look broad** — accept it's too much; scan for the one thing that's off.
   (Service account on RDP.)
3. **Pivot** — on IP, on account, and when strings don't propagate, on **time**.
   (7045/7036 that don't carry the account.)
4. **Assemble** — the story is the cross-channel sequence.
5. **Map to ATT&CK** — last, for the report.

Every command above is deterministic against the generated data. Change the
scenario in `make_demo_data.py` and rebuild to make your own teaching cases.
