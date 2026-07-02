# Contributing to evtx-hunt

Thanks for your interest. This project stays deliberately small: a standard-
library engine that rarely changes, and JSON hunt definitions that carry the
investigative knowledge. Most contributions are new or improved hunts — those
need no Python at all.

## Ground rules

- **Standard library only.** No third-party dependencies in `hunt.py` or
  `evtx_json_search.py`. Portability and auditability are features.
- **No case data.** Never include real IOCs, hostnames, usernames, internal IP
  addresses, or client-identifying detail — in code, hunts, samples, commits,
  or issues. Use RFC 5737 documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`) and `example.local` names.
- **The engine does not classify.** Hunts over-collect; deciding what is
  malicious is the analyst's job. Don't add logic that tags, scores, or
  suppresses events as "benign" beyond the explicit `exclude_*` filters.
- **Preserve provenance.** Don't change the CSV column contract or drop the raw
  JSONL output.

## Contributing a hunt

1. Add `hunts/<name>.json`. See the README's "Writing hunts" section for the
   full field reference (`terms`, `event_ids`, `providers`, `channels`,
   `provider_event_ids`, `exclude_*`, `activity_map`, `include`).
2. Keep it generic. No case-specific indicators. Document noisy Event IDs or
   providers in the `description` so analysts know what to expect.
3. Prefer `provider_event_ids` when an Event ID is only meaningful for a
   specific provider — Event IDs are not globally unique.
4. Keep `exclude_*` lists tight and defensible. Excluding known EDR/AV binaries
   from an LSASS-access hunt is reasonable; excluding dual-use tools that
   attackers also abuse (e.g. `taskmgr.exe`) hides evidence.
5. If your hunt fits first-pass triage and isn't noisy, consider whether it
   belongs in `investigation.json`. High-noise hunts (PowerShell, scheduled
   tasks) stay out of the meta-hunt by design.

## Contributing engine changes

Engine changes are welcome but held to a higher bar — they affect every hunt.

1. Add or update a test in `tests/test_hunt.py` covering the behavior.
2. If you need new fixture events, extend `examples/sample_events.jsonl`
   (synthetic only) rather than depending on private data.
3. Run the suite:

   ```bash
   python3 tests/test_hunt.py
   ```

   CI runs the same suite on every push and pull request.

## Pull requests

- One logical change per PR; a batch of related new hunts is fine.
- Describe what log source / behavior the hunt covers and, for engine changes,
  what the new test proves.
- Confirm `python3 tests/test_hunt.py` passes locally.

By contributing, you agree your contributions are licensed under the project's
[MIT License](LICENSE).
