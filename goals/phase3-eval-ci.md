# Phase 3 — Grow the labeled dataset + wire `cli.py eval` into CI

## Dataset growth

- [x] Grew `eval/labeled_sample.jsonl` from 12 to 24 examples — 2 per new
      [Track 1](phase3-normalizers.md) source (azure_monitor, google_secops,
      zeek, sysmon, paloalto, fortinet), 1 malicious + 1 benign each,
      12 malicious/12 benign overall. Two malicious examples deliberately hit
      `CRITICAL_ASSETS` (`jump-host`, `dc02`) for realism.

Result on the real engine: **triage recall rose from 0.833 to 0.917** (strict
precision stayed 1.0, no new false escalations at that operating point) — the
0.8 CI threshold from T3.2 now has more margin, not less. Two triage false
positives exist by design and aren't cause for concern: the pre-existing
curl-user-agent Suricata line, and the new Zeek `SSL::Invalid_Server_Cert`
benign example — Zeek notices are deliberately never noise-tier (see
[phase3-normalizers.md](phase3-normalizers.md)), so a human correctly having to
glance at a self-signed-cert warning and dismiss it is the design working as
intended, not a bug.

## CI gate

1. **`cli.py`'s `eval` subcommand gains a threshold flag:**
   `p_eval.add_argument("--min-triage-recall", type=float, default=None)`. In
   `cmd_eval`, after computing the report: if the flag is set and
   `report["triage"]["recall"]` is not `None` and falls below it, print a clear
   message and `sys.exit(1)` (mirrors the existing `ValueError` → exit(1) path). If
   the metric is `None` (undefined — too few examples of a class), don't fail;
   nothing to gate on.
   - Chose `triage` (ESCALATE+REVIEW) over `strict` as the more actionable operating
     point, matching the README's own framing ("silent misses" matter most).

2. **`.github/workflows/ci.yml`:** new job `eval-gate`, `needs: test`, single Python
   version (3.12). Steps: checkout, setup-python, `python cli.py eval
   eval/labeled_sample.jsonl --min-triage-recall 0.8 --json --summary-only`
   (`--summary-only` keeps CI logs short). Non-zero exit fails the job.
   - Threshold (0.8) is a starting point — tune once the dataset has more real
     examples.

## Chunk order

- [x] `cli.py` `--min-triage-recall` flag + `cmd_eval` gate logic
- [x] `.github/workflows/ci.yml` `eval-gate` job (threshold 0.8; current real
      dataset scores 0.833 triage recall, so there's a small margin — revisit
      once the dataset grows in the next chunk)
- [ ] Dataset growth (interleave with Track 1 normalizer chunks as they land, or as
      one batch at the end)

## Verification

- Full suite green after the flag/CI changes (they don't touch existing behavior when
  the flag is omitted).
- Locally: `python cli.py eval eval/labeled_sample.jsonl --min-triage-recall 0.8
  --json` passes on the current (good) dataset.
- Sanity-check the gate actually gates: temporarily pass an unreasonably high
  threshold (e.g. `--min-triage-recall 0.99`) locally and confirm non-zero exit —
  don't commit this, just a manual check.
