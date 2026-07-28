# Phase 3 — Expand the ATT&CK keyword table

`sift/core/attack.py`: `KEYWORD_TECHNIQUES` has 48 entries / 31 techniques today.

## New keyword entries

Grounded in the new [Track 1](phase3-normalizers.md) sources' vocabulary and general
coverage gaps:

| Keyword | Technique | Notes |
|---|---|---|
| `"mshta"` | T1218.005 | LOLBin |
| `"regsvr32"` | T1218.010 | LOLBin |
| `"rundll32"` | T1218.011 | LOLBin |
| `"bitsadmin"` / `"bits job"` | T1197 | BITS Jobs |
| `"certutil"` | T1105 | Ingress Tool Transfer (more common usage than T1140) |
| `"dns tunneling"` / `"dns tunnel"` | T1071.004 | DNS C2 |
| `"beacon"` / `"c2 beacon"` | T1071 | Application Layer Protocol |
| `"command and control"` | T1071 | Application Layer Protocol |
| `"createremotethread"` / `"process hollowing"` | T1055 | Process Injection |
| `"sql injection"` | T1190 | Exploit Public-Facing Application |
| `"webshell"` | T1505.003 | Server Software Component |
| `"port scan"` / `"address scan"` | T1046 | Network Service Discovery (also covers Zeek's `Scan::` note family) |

## Native-ID extraction

Extend `_native_techniques()` with a Google SecOps branch: Chronicle YARA-L rules
often carry MITRE tags in `detection[].ruleLabels` (e.g. a label value like
`"mitre_technique_id: T1110"`) — parse if present. Matches the existing precedence:
native > `ATTACK_RULE_MAP` > keyword.

## Chunk order

- [x] New `KEYWORD_TECHNIQUES` entries. Correction from the original table
      above: "sql injection"/"web attack"/"command and control"/"beacon"/
      "webshell"/"web shell" already existed before Phase 3 (discovered via
      T1.5's smoke test) — dropped as redundant. Also swapped "address scan"
      for "scanned": Zeek's actual `Scan::Address_Scan` notice text
      ("...scanned at least 15 unique hosts on port 445/tcp...") doesn't
      contain the literal phrase "port scan"/"address scan", so "scanned"
      gives real coverage where the planned phrase wouldn't have matched.
      Final set: mshta->T1218.005, regsvr32->T1218.010, rundll32->T1218.011,
      bitsadmin/bits job->T1197, certutil->T1105, dns tunnel(ing)->T1071.004,
      createremotethread/process hollowing->T1055, scanned->T1046. New
      TECHNIQUE_NAMES entries for T1218.005/.010/.011, T1197, T1071.004.
- [x] Google SecOps native-ID branch in `_native_techniques()` — handles both
      a bare technique-ID string and a `{"key":..., "value":...}` pair in
      `detection[].ruleLabels` (Chronicle's exact shape isn't standardized;
      unrelated labels are silently dropped by the existing ID-format check).
- [x] `tests/test_attack_metrics.py` — 7 new tests (6 keyword cases including
      the Zeek-realistic "scanned" text, 3 Google SecOps native-ID cases).

This completes Track 4 and Phase 3 overall. Full suite green at 437.

## Verification

`tests/test_attack_metrics.py`'s `TestAttackTagging` covers the new keywords and the
native branch; spot-check via `attack.map_techniques()` on a couple of the new sample
alerts once Track 1 lands.
