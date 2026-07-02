#!/usr/bin/env python3
"""Generate a synthetic EvtxECmd JSONL mini-incident for the demo walkthrough.

Fully synthetic. Documentation IP ranges (RFC 5737), example.local hostnames,
invented account and file names. Deterministic: same output every run, so the
DEMO.md commands always produce the documented counts.

Usage:
    python3 make_demo_data.py > demo_events.jsonl
"""

import json
import sys
from datetime import datetime, timedelta

HOST = "SRV-APP01.example.local"

# ---- The planted incident (the story the analyst must reconstruct) ----
# Attacker pivots in over RDP, runs PsExec, dumps LSASS; Defender catches it.
ATTACKER_IP = "192.0.2.77"
COMPROMISED_ACCT = "svc_deploy"
SVC_NAME = "PSEXESVC"
MALICIOUS_SVC = "kQrtZ"   # random-looking service name for the comsvcs one-liner

# Incident happens mid-window. Security log is deliberately made to cover only
# a short, recent slice — it rolled over and cannot answer questions about the
# incident time. That gap is the demo's first lesson.
INCIDENT = datetime(2026, 1, 15, 22, 40, 0)


def event(provider, channel, eid, when, data, user=""):
    sys_block = {
        "Provider": {"@Name": provider},
        "EventID": {"#text": str(eid)},
        "TimeCreated": {"@SystemTime": when.strftime("%Y-%m-%d %H:%M:%S.%f") + "0"},
        "Channel": channel,
        "Computer": HOST,
        "EventRecordID": str(event.counter),
    }
    if user:
        sys_block["Security"] = {"@UserID": user}
    event.counter += 1
    return {"Event": {"System": sys_block, "EventData": data}}


event.counter = 1000
rows = []


def emit(*args, **kwargs):
    rows.append(event(*args, **kwargs))


# ---------------------------------------------------------------------------
# BACKGROUND NOISE — routine activity so a broad hunt returns too much to read.
# ---------------------------------------------------------------------------

# Routine service state changes (7036) across three days — the channel RDP's
# key 7036 lives in, so it shows why Event IDs alone are noisy.
for day in range(13, 16):
    for h in range(0, 24, 3):
        for svc in ("Windows Update", "BITS", "WinHTTP Web Proxy Auto-Discovery",
                    "Windows Defender Antivirus Network Inspection"):
            emit("Service Control Manager", "System", 7036,
                 datetime(2026, 1, day, h, 5, 0),
                 {"Data": [{"@Name": "param1", "#text": svc},
                           {"@Name": "param2", "#text": "running"}]})

# Routine interactive/service logons (4624) — but Security only covers a narrow
# recent window (rolled over), so none of these touch incident time.
SECURITY_START = datetime(2026, 1, 16, 3, 15, 0)
for i in range(60):
    emit("Microsoft-Windows-Security-Auditing", "Security", 4624,
         SECURITY_START + timedelta(seconds=i * 20),
         {"SubjectUserName": HOST.split(".")[0] + "$",
          "TargetUserName": "svc_monitor",
          "LogonType": "5",
          "IpAddress": "-"},
         user="S-1-5-18")

# Routine PowerShell engine lifecycle noise.
for day in range(13, 16):
    for h in range(8, 18, 2):
        emit("Windows PowerShell", "Windows PowerShell", 400,
             datetime(2026, 1, day, h, 12, 0),
             {"Data": ["Engine state is changed from None to Available."]})
        emit("Windows PowerShell", "Windows PowerShell", 403,
             datetime(2026, 1, day, h, 12, 30),
             {"Data": ["Engine state is changed from Available to Stopped."]})

# Routine Defender scan completions (not detections).
for day in range(13, 16):
    emit("Microsoft-Windows-Windows Defender",
         "Microsoft-Windows-Windows Defender/Operational", 1001,
         datetime(2026, 1, day, 2, 0, 0),
         {"Product Name": "Microsoft Defender Antivirus",
          "Scan Type": "Antimalware", "Scan Parameters": "Quick Scan"})

# Legitimate scheduled task noise.
for day in range(13, 16):
    emit("Microsoft-Windows-TaskScheduler",
         "Microsoft-Windows-TaskScheduler/Operational", 200,
         datetime(2026, 1, day, 6, 0, 0),
         {"Data": [{"@Name": "ActionName",
                    "#text": "C:\\Program Files\\Vendor\\updater.exe"},
                   {"@Name": "TaskName", "#text": "\\Vendor\\AutoUpdate"}]})

# Routine RDP session by a legitimate admin from an internal host, days before.
emit("Microsoft-Windows-TerminalServices-RemoteConnectionManager",
     "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
     1149, datetime(2026, 1, 13, 14, 2, 0),
     {"Data": [{"@Name": "Param1", "#text": "admin_jdoe"},
               {"@Name": "Param2", "#text": "EXAMPLE"},
               {"@Name": "Param3", "#text": "198.51.100.20"}]})
emit("Microsoft-Windows-TerminalServices-LocalSessionManager",
     "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
     21, datetime(2026, 1, 13, 14, 2, 30),
     {"User": "EXAMPLE\\admin_jdoe", "SessionID": "2", "Address": "198.51.100.20"})

# ---------------------------------------------------------------------------
# THE INCIDENT — the chain the analyst reconstructs by pivoting.
# ---------------------------------------------------------------------------

# 1) Inbound RDP authentication from the attacker IP.
emit("Microsoft-Windows-TerminalServices-RemoteConnectionManager",
     "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
     1149, INCIDENT,
     {"Data": [{"@Name": "Param1", "#text": COMPROMISED_ACCT},
               {"@Name": "Param2", "#text": "EXAMPLE"},
               {"@Name": "Param3", "#text": ATTACKER_IP}]})

# 2) New RDP session created for that account.
emit("Microsoft-Windows-TerminalServices-LocalSessionManager",
     "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
     21, INCIDENT + timedelta(seconds=6),
     {"User": "EXAMPLE\\" + COMPROMISED_ACCT, "SessionID": "3",
      "Address": ATTACKER_IP})

# 3) PsExec service installed (7045).
emit("Service Control Manager", "System", 7045,
     INCIDENT + timedelta(minutes=1, seconds=20),
     {"Data": [{"@Name": "ServiceName", "#text": SVC_NAME},
               {"@Name": "ImagePath", "#text": "%SystemRoot%\\PSEXESVC.exe"},
               {"@Name": "ServiceType", "#text": "user mode service"},
               {"@Name": "AccountName", "#text": "LocalSystem"}]})

# 4) PSEXESVC transitions to running (7036) — the pivotal event that maps to
#    no single ATT&CK technique cleanly, yet confirms remote execution.
emit("Service Control Manager", "System", 7036,
     INCIDENT + timedelta(minutes=1, seconds=22),
     {"Data": [{"@Name": "param1", "#text": SVC_NAME},
               {"@Name": "param2", "#text": "running"}]})

# 5) Malicious service: comsvcs.dll LSASS dump one-liner (7045). One event that
#    is simultaneously several techniques.
emit("Service Control Manager", "System", 7045,
     INCIDENT + timedelta(minutes=2, seconds=5),
     {"Data": [{"@Name": "ServiceName", "#text": MALICIOUS_SVC},
               {"@Name": "ImagePath",
                "#text": ("%COMSPEC% /Q /c for /f \"tokens=1,2 delims= \" "
                          "%A in ('\"tasklist /fi \"Imagename eq lsass.exe\" "
                          "| find \"lsass\"\"') do rundll32.exe "
                          "C:\\windows\\System32\\comsvcs.dll, MiniDump %B "
                          "\\Windows\\Temp\\dGh2.bin full")},
               {"@Name": "ServiceType", "#text": "user mode service"},
               {"@Name": "AccountName", "#text": "LocalSystem"}]})

# 6) Defender detects and remediates the LSASS dump tooling.
for eid, off in ((1116, 130), (1117, 150)):
    emit("Microsoft-Windows-Windows Defender",
         "Microsoft-Windows-Windows Defender/Operational", eid,
         INCIDENT + timedelta(seconds=off),
         {"Product Name": "Microsoft Defender Antivirus",
          "Threat Name": "VirTool:Win32/DumpLsassProc.C",
          "Severity Name": "Severe",
          "Category Name": "Tool",
          "Process Name": "C:\\Windows\\System32\\rundll32.exe",
          "Path": "file:_\\Windows\\Temp\\dGh2.bin"})

# ---- Output, sorted by record id (emission order) ----
for r in rows:
    sys.stdout.write(json.dumps(r) + "\n")
# One malformed line to exercise parse-error handling / counting.
sys.stdout.write("this line is not valid json\n")
