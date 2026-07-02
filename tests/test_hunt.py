#!/usr/bin/env python3
"""Smoke tests for hunt.py and evtx_json_search.py.

Runs the tools against examples/sample_events.jsonl and checks match counts,
date filtering, exclusions, dedupe, and CSV integrity. Standard library only.

Usage: python3 tests/test_hunt.py
"""

import csv
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HUNT = REPO / "hunt.py"
SEARCH = REPO / "evtx_json_search.py"
SAMPLE = REPO / "examples" / "sample_events.jsonl"


def run_hunt(hunt, *extra):
    outdir = tempfile.mkdtemp(prefix="evtx_hunt_test_")
    result = subprocess.run(
        [sys.executable, str(HUNT), hunt, str(SAMPLE), "--outdir", outdir, *extra],
        capture_output=True, text=True, check=True,
    )
    return Path(outdir), result.stdout


def read_rows(outdir, hunt):
    with open(outdir / f"{hunt}_results.csv", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


class HuntTests(unittest.TestCase):

    def test_provider_event_ids(self):
        """rdp hunt matches TS providers only; fake-provider EID 21 excluded."""
        outdir, _ = run_hunt("rdp")
        rows = read_rows(outdir, "rdp")
        self.assertEqual(len(rows), 4)
        self.assertTrue(all("TerminalServices" in r["Evidence Source"] for r in rows))

    def test_date_window(self):
        outdir, _ = run_hunt("rdp", "--start", "2026-01-15", "--end", "2026-01-16")
        self.assertEqual(len(read_rows(outdir, "rdp")), 2)

    def test_start_timestamp(self):
        outdir, _ = run_hunt("rdp", "--start", "2026-01-15T23:00:00Z")
        self.assertEqual(len(read_rows(outdir, "rdp")), 2)

    def test_contains(self):
        outdir, _ = run_hunt("rdp", "--contains", "192.0.2.10")
        self.assertEqual(len(read_rows(outdir, "rdp")), 2)

    def test_contains_any(self):
        outdir, _ = run_hunt("rdp", "--contains-any", "192.0.2.10",
                             "--contains-any", "198.51.100.7")
        self.assertEqual(len(read_rows(outdir, "rdp")), 4)

    def test_exclude_processes_and_dedupe(self):
        """MsMpEng.exe lsass access excluded; duplicate record deduped."""
        outdir, _ = run_hunt("credential_access")
        rows = read_rows(outdir, "credential_access")
        self.assertEqual(len(rows), 2)
        self.assertFalse(any("MsMpEng" in r["Details/Comments"] for r in rows))
        summary = (outdir / "credential_access_summary.txt").read_text()
        self.assertIn("Duplicates suppressed: 1", summary)
        self.assertIn("Total matches before dedupe: 3", summary)

    def test_csv_special_chars_roundtrip(self):
        outdir, _ = run_hunt("credential_access")
        rows = read_rows(outdir, "credential_access")
        details = " ".join(r["Details/Comments"] for r in rows)
        self.assertIn('has,comma and "quotes" and |', details)

    def test_activity_hunts_line(self):
        """Hunts provenance is a blank-line-separated block in Activity."""
        outdir, _ = run_hunt("investigation")
        rows = read_rows(outdir, "investigation")
        self.assertTrue(all("\n\nHunts: " in r["Activity Description"] for r in rows))

    def test_meta_hunt_merges(self):
        outdir, _ = run_hunt("investigation")
        rows = read_rows(outdir, "investigation")
        self.assertTrue(any("credential_access, services" in
                            r["Activity Description"] for r in rows))

    def test_jsonl_preserved(self):
        outdir, _ = run_hunt("rdp")
        lines = (outdir / "rdp_results.jsonl").read_text().strip().splitlines()
        self.assertEqual(len(lines), 4)

    def test_summary_source_coverage(self):
        """Summary reports per-channel coverage over all scanned records."""
        outdir, _ = run_hunt("rdp")
        summary = (outdir / "rdp_summary.txt").read_text()
        self.assertIn("Source coverage", summary)
        # Coverage counts all records in a channel, not just matched ones.
        self.assertRegex(summary, r"System\t\d+\t2026-01")

    def test_search_tool_date_filter(self):
        result = subprocess.run(
            [sys.executable, str(SEARCH), str(SAMPLE), "192.0.2.10",
             "--start", "2026-01-15T23:00:00Z"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("Matches: 1", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
