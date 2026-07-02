@echo off
REM ============================================================
REM stage_and_parse.bat
REM
REM Stage a "tier 1" set of EVTX logs and parse them with
REM EvtxECmd into a single JSONL file ready for hunt.py.
REM
REM Why stage instead of parsing everything: you control exactly
REM which channels are in scope, and the staged folder documents
REM what was (and was not) parsed. Hunts can only find what you
REM stage — if a channel is missing here, it is missing from
REM every hunt. Review this list against your investigation type
REM before running.
REM
REM Requires EvtxECmd.exe (Eric Zimmerman tools) on PATH or in
REM this directory. The %%4 sequences are literal %4 characters
REM in the EVTX filenames.
REM ============================================================
setlocal
set SRC=.\logs
set STAGE=.\staged_evtx
set OUT=.\parsed
set CASE=case_export
set LOG=run.log

echo Starting EVTX parse: %DATE% %TIME% > "%LOG%"
rmdir /S /Q "%STAGE%" >> "%LOG%" 2>&1
mkdir "%STAGE%" >> "%LOG%" 2>&1
mkdir "%OUT%" >> "%LOG%" 2>&1

REM --- Core ---
copy "%SRC%\Security.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\System.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Application.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1

REM --- Defender ---
copy "%SRC%\Microsoft-Windows-Windows Defender%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1

REM --- SMB server / client ---
copy "%SRC%\Microsoft-Windows-SMBServer%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-SMBServer%%4Security.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-SMBServer%%4Audit.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-SMBClient%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-SmbClient%%4Connectivity.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-SmbClient%%4Security.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1

REM --- Remote execution / management ---
copy "%SRC%\Microsoft-Windows-WMI-Activity%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-WinRM%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-PowerShell%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Windows PowerShell.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-TaskScheduler%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-NTLM%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1

REM --- RDP / Terminal Services ---
REM Easy to miss and critical for inbound RDP: RemoteConnectionManager
REM (1149) and LocalSessionManager (21/24/25).
copy "%SRC%\Microsoft-Windows-TerminalServices-RemoteConnectionManager%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-TerminalServices-RemoteConnectionManager%%4Admin.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-TerminalServices-LocalSessionManager%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-TerminalServices-LocalSessionManager%%4Admin.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%%4Admin.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1
copy "%SRC%\Microsoft-Windows-TerminalServices-RDPClient%%4Operational.evtx" "%STAGE%\" /Y >> "%LOG%" 2>&1

echo. >> "%LOG%"
echo Staged files: >> "%LOG%"
dir "%STAGE%\*.evtx" /B >> "%LOG%" 2>&1

echo Running EvtxECmd with full JSON export... >> "%LOG%"
EvtxECmd.exe -d "%STAGE%" --json "%OUT%" --jsonf %CASE%_tier1_full.json --fj --met true >> "%LOG%" 2>&1

echo Finished: %DATE% %TIME% >> "%LOG%"
type "%LOG%"
pause
