# Phase 3 — New scoring signals

4 new stdlib signals: DNS-tunneling entropy, LOLBin keywords, process-lineage anomaly,
refined impossible-travel. All four designed to need **zero DB schema changes** —
either stateless (single-alert heuristics reading fields already on the normalized
dict) or reusing/extending existing history queries.

## The pattern

A `check_<name>(alert, ctx)` function in `sift/core/checks.py` returning
`_line(label, points, detail)` or `None`, added to `ALL_CHECKS`, a
`config.WEIGHTS["<name>"]` entry with an explanatory comment, a `TestCheck<Name>`
class in `tests/test_checks.py`, a README `### Scoring signals` table row.

> **Branch note (as of this writing):** PR #6 (Phase 2.3, the `_queries.py` split +
> real Postgres backend) is open but not merged. If it's still unmerged when you reach
> item 4 below, add the new query directly to `sift/storage/sqlite_backend.py` (the
> current `main` structure), not `_queries.py` (doesn't exist on `main` yet). Once #6
> merges, move it into `_queries.py` like everything else so both backends share it.

## 1. LOLBin keywords (`check_lolbin`)

Stateless. Reads `alert.get("command_line")` (populated by `normalize_sysmon`; also
worth backfilling into `normalize_crowdstrike` from `event.get("CommandLine")` and
`normalize_osquery` from `cols.get("cmdline")` — both already present in raw payloads
today but currently discarded), falling back to `rule_desc`/`raw` text if absent.

- `LOLBIN_BINARIES` set: `powershell.exe, certutil.exe, mshta.exe, rundll32.exe,
  regsvr32.exe, bitsadmin.exe, wmic.exe, cscript.exe, wscript.exe, msbuild.exe,
  installutil.exe`
- `LOLBIN_SUSPICIOUS_ARGS` list: `-enc, -encodedcommand, -nop, -windowstyle hidden,
  downloadstring, iex, frombase64string, /i:http, bitsadmin /transfer`
- Case-insensitive substring match on the command line.
- Points: `WEIGHTS["lolbin"]` — suggest +30 (tier similar to `critical_asset`).

## 2. DNS-tunneling entropy (`check_dns_tunneling`)

Stateless. Reads `alert.get("dns_query")` (populated by `normalize_sysmon` EventID 22;
a Zeek DNS-notice path or dedicated Zeek `dns.log` normalizer is a natural follow-up,
out of scope here).

- Compute Shannon entropy of the leftmost label(s) — the classic tunneling tell:
  high-entropy, long, many-labeled subdomains. Pure stdlib (`math.log2`,
  `collections.Counter`).
- Config: `DNS_ENTROPY_THRESHOLD` (suggest 3.5 bits/char), `DNS_QUERY_MIN_LEN`
  (suggest 40 chars, avoids false-positiving on normal long-but-low-entropy hostnames).
- Points: `WEIGHTS["dns_tunneling"]` — suggest +40 (high-confidence when both entropy
  and length trip).

## 3. Process-lineage anomaly (`check_process_lineage`)

Stateless. Reads `alert.get("parent_process")` + the child process field.

- `SUSPICIOUS_LINEAGE` list of (parent-substring, child-substring) pairs: office/PDF/
  browser apps spawning script interpreters or LOLBins — `winword.exe → powershell.exe`,
  `excel.exe → cmd.exe`, `outlook.exe → wscript.exe`, `acrobat.exe → cmd.exe`,
  `chrome.exe → powershell.exe`.
- Plus a general office-or-browser-parent + LOLBin-child pattern, reusing item 1's
  `LOLBIN_BINARIES` set.
- Points: `WEIGHTS["process_lineage"]` — suggest +35.

## 4. Refined impossible-travel (extends `check_velocity`)

Currently counts *distinct* IPs in a fixed window (`ctx["recent_ips"]`), ignoring *how
fast* they switched.

- New portable query (see branch note above): `recent_source_ip_events(conn, src_user,
  cutoff)` — same shape as the existing `recent_distinct_source_ips` but returns
  `(src_ip, received_at)` pairs instead of a `DISTINCT` set. Wire through `db.py` and
  the backend(s); call from `scorer.py::_build_local_context` alongside the existing
  call.
- `check_velocity` also computes the minimum time gap between two *different*-IP
  alerts; below `VELOCITY_MIN_GAP_MINUTES` (suggest 10), add bonus points on top of
  the existing IP-count signal — not a separate check, so the README's existing
  "IP velocity" row just gets an updated Notes cell.
- Keeps the "no GeoIP needed" design constraint — pure IP-set/timestamp math.

## Chunk order

- [x] LOLBin keywords
- [x] DNS-tunneling entropy (added a hyphen/underscore-free pre-filter beyond
      the original design — raw char-level entropy alone false-positived on
      ordinary long hyphenated hostnames, e.g. "static-assets-cdn-us-east-1-
      prod" scores ~3.6 bits/char, above the 3.5 threshold)
- [x] Process-lineage anomaly (needed a 4th normalize_sysmon field, `image`,
      for the child process — added alongside command_line/parent_process/
      dns_query)
- [x] Refined impossible-travel. Branch note (PR #6/Phase 2.3 not merged when
      this landed): the new query went into sqlite_backend.py directly (the
      current main structure), not _queries.py.

All 4 done. Full suite green at 426 (was 397 pre-Track-2).

Each: implement → full suite green → commit.

## Verification

New `TestCheck<Name>` classes per signal, plus one `TestScoreAlert`-level integration
check (`tests/test_scorer.py`) that a synthetic alert with a known LOLBin command line
lands with the expected extra points.
