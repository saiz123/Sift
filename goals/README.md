# goals/ — detailed phase breakdowns

[`GOALS.md`](../GOALS.md) at the repo root is the living top-level checklist —
what's done, what's next, one line of status per item. It stays concise on
purpose.

This folder holds the detailed, execute-without-re-research breakdown for
phases whose scope outgrows a checklist — starting with Phase 3, which bundles
four largely-independent tracks (new normalizers, new scoring signals, the
eval/CI gate, and ATT&CK keyword expansion). Each file below is self-contained:
exact field mappings, distinguishing keys, config knobs, and a chunk order, so
a session can pick one up cold.

- [phase3-normalizers.md](phase3-normalizers.md) — 6 new source normalizers
- [phase3-scoring-signals.md](phase3-scoring-signals.md) — 4 new stdlib signals
- [phase3-eval-ci.md](phase3-eval-ci.md) — labeled dataset growth + CI gate
- [phase3-attack-keywords.md](phase3-attack-keywords.md) — ATT&CK keyword table

Update GOALS.md's checkboxes as items land; update these files' own checkboxes
in step. GOALS.md is the source of truth for done/not-done; these files are the
source of truth for how.
