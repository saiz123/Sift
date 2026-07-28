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

- [ ] New `KEYWORD_TECHNIQUES` entries (table above)
- [ ] Google SecOps native-ID branch in `_native_techniques()`
- [ ] `tests/test_attack_metrics.py` cases for both

## Verification

`tests/test_attack_metrics.py`'s `TestAttackTagging` covers the new keywords and the
native branch; spot-check via `attack.map_techniques()` on a couple of the new sample
alerts once Track 1 lands.
