# Phase 3 — New normalizers

6 new source normalizers (GOALS.md's "Sentinel/Azure Monitor, Google SecOps, Zeek,
Sysmon, Palo Alto/Fortinet" bullet groups 4 items but is actually 6 distinct payload
shapes — see Scope note below).

## The pattern (every source repeats this exactly)

1. `normalize_<source>(raw)` in `sift/core/normalize.py`: return `None` to skip (not a
   dict, or shape doesn't match this source), or a flat dict with keys `source,
   rule_id, rule_desc, rule_level (0-15), severity_detail, src_ip, src_user, target,
   file_hash, timestamp, raw`. All leaf values through `_to_str()`.
2. Add to `NORMALIZERS_BY_SOURCE` (`normalize.py`, used by the enrichment worker's
   `reconstruct_alert`) and to `WEBHOOK_NORMALIZERS` in `sift/handlers/webhooks.py`
   (`/webhook/<source>` route).
3. Add a distinguishing branch to `_guess_endpoint()` in **both** `cli.py` (~line 24-44)
   and `send_sample.py` — order matters (first match wins); put narrower checks before
   broad ones (e.g. the existing `"@timestamp" in raw` Elastic catch-most-things check).
4. Add `sample_alerts/<source>_<noun>.json`.
5. Add `tests/test_normalize_<source>.py` mirroring `test_normalize_crowdstrike.py`:
   a `_event(**overrides)` factory, happy path, severity-mapping table, unrecognized/
   missing severity, field-fallback chains, non-matching-shape → `None`, non-dict →
   `None`.
6. README: row in `## Supported sources`, a `python cli.py send
   sample_alerts/<source>_<noun>.json` line, bump the "N tests" count under
   `## Development`.
7. Only if the source carries native MITRE ATT&CK IDs worth trusting over the keyword
   fallback: branch in `_native_techniques()` (`sift/core/attack.py`) — see
   [phase3-attack-keywords.md](phase3-attack-keywords.md).

## Scope note

Sentinel *incidents* via the Microsoft Graph Security API are **already** handled by
`normalize_m365` (README already lists "Defender for Endpoint, Identity, Cloud Apps, or
**Sentinel**"). The genuinely new surface is the **Azure Monitor common alert schema**
(Action-Group-webhook format for KQL-based scheduled analytics rules) — a different
shape. Sysmon forwarded via Winlogbeat's ECS module already has `@timestamp` and hits
`normalize_elastic` today; the new `normalize_sysmon` targets **raw** EventID/EventData
JSON, which is also where the `command_line`/`parent_process`/`dns_query` fields
[Track 2](phase3-scoring-signals.md) needs come from. "Palo Alto/Fortinet" is two
distinct vendors — the codebase never combines shapes into one normalizer.

## Per-source design

Researched against public vendor docs — **verify against a real exported sample before
merging**; vendor formats have minor version drift.

### 1. `normalize_azure_monitor`
Azure Monitor common alert schema (Action Group webhook).
- Distinguishing key: `raw.get("schemaId") == "azureMonitorCommonAlertSchema"`
- Fields: `data.essentials.{alertId, alertRule, severity, monitoringService,
  alertTargetIDs, firedDateTime}`; best-effort detail from `data.alertContext`
  (shape varies by signal type)
- Severity map (own dict, `_CS_SEVERITY_LEVELS`-style): `{"sev0": 15, "sev1": 12,
  "sev2": 8, "sev3": 4, "sev4": 1}` (case-insensitive)
- `rule_id` = `alertId`; `rule_desc` = `alertRule`; `target` = first of
  `alertTargetIDs`; `src_ip`/`src_user`/`file_hash` usually `None`

### 2. `normalize_google_secops`
Chronicle/Google SecOps rule-detection webhook.
- Distinguishing key: `raw.get("type") == "RULE_DETECTION"` and `"detection" in raw`
  (list)
- Fields: `detection[0].{ruleName, ruleId, description, urlBackToProduct}`
- Severity: not consistently top-level — check `detection[0].get("severity")`,
  best-effort map `{"critical":15,"high":12,"medium":8,"low":4,"informational":1}`,
  default 8 if absent (**known gap** — document in the normalizer's docstring)
- `rule_id` = `ruleId`; `rule_desc` = `ruleName` (+ `description` if present)

### 3. `normalize_zeek`
Zeek `notice.log` (JSON writer output).
- Distinguishing key: `"note" in raw and "id.orig_h" in raw` — Zeek's JSON keys are
  flattened with literal dots (`id.orig_h` is one top-level key, not nested)
- Fields: `note` (notice type, e.g. `"SSL::Invalid_Server_Cert"`,
  `"Scan::Address_Scan"`) → `rule_id`; `msg`/`sub` → `rule_desc`; `id.orig_h`/
  `id.resp_h` → `src_ip`/`target`; `uid` → not a dedicated column, stays in `raw`
- Severity: no native field — own `_ZEEK_NOTE_SEVERITY` dict keyed by note-type prefix
  before `::` or exact match (`"Intel::"` → 12, `"Scan::"` → 8,
  `"SSL::Invalid_Server_Cert"` → 6), default 6 (Zeek notices are inherently
  "worth a glance," never noise-tier)

### 4. `normalize_sysmon`
Raw Sysmon EventID/EventData JSON (not the Winlogbeat/ECS path — that already hits
`normalize_elastic`).
- Distinguishing key: `"EventID" in raw and "Image" in raw`, or nested
  `raw.get("Event", {}).get("EventData", {})` — try flat first, fall back to nested
- Fields by EventID: 1 (ProcessCreate) → `Image`, `CommandLine`, `ParentImage`,
  `ParentCommandLine`, `User`, `Hashes`; 22 (DnsQuery) → `Image`, `QueryName`,
  `QueryResults`
- Populate **new alert-dict keys**: `command_line` (from `CommandLine`),
  `parent_process` (from `ParentImage`), `dns_query` (from `QueryName`, EventID 22
  only) — read by Track 2's LOLBin/process-lineage/DNS-entropy signals. Not persisted
  as dedicated DB columns (recoverable via `raw_json`) — **no schema migration**.
- `target` = `User` or hostname; `rule_id` = `str(EventID)`; `rule_desc` built from
  event-type name + Image/CommandLine
- Severity: no native field — `_SYSMON_EVENT_SEVERITY` dict by EventID (low baseline
  for 1/3, higher for 8 CreateRemoteThread, 10 ProcessAccess, 25 ProcessTampering),
  default 5

### 5. `normalize_paloalto`
PAN-OS THREAT log (JSON export via log forwarding profile).
- Distinguishing key: `raw.get("type") == "THREAT"` (secondary confirmation:
  `"sub_type"`/`"subtype"` present)
- Fields: `severity` (`"critical"/"high"/"medium"/"low"/"informational"` — own map,
  values differ from CrowdStrike's so a distinct dict); `threat-name`/`threatid` →
  `rule_desc`; `rule` (PAN-OS security rule name) → `rule_id` if no threat id;
  `src`/`srcuser` → `src_ip`/`src_user`; `dst` → `target`
- `file_hash`: best-effort `raw.get("filedigest")` (WildFire subtype only)

### 6. `normalize_fortinet`
FortiGate UTM/IPS log (JSON via FortiAnalyzer/syslog JSON).
- Distinguishing key: `"devid" in raw and "logdesc" in raw`
- Fields: `level` (classic syslog severity names: `emergency/alert/critical/error/
  warning/notice/information/debug` — own map to 0-15, e.g. emergency=15, alert=14,
  critical=13, error=10, warning=7, notice=5, information=3, debug=1); `attack`
  (name) or `logdesc` → `rule_desc`; `attackid` → `rule_id`; `srcip`/`user` →
  `src_ip`/`src_user`; `dstip` → `target`

## Chunk order

1. [x] `normalize_azure_monitor`
2. [x] `normalize_google_secops`
3. [x] `normalize_zeek`
4. [x] `normalize_sysmon`
5. [x] `normalize_paloalto`
6. [x] `normalize_fortinet`

All 6 done. Full suite green at 397 (was 340 pre-Track-1). Note for Track 4: the
"sql injection" -> T1190 keyword from the attack-keywords doc already existed in
`KEYWORD_TECHNIQUES` before this track landed — drop that line from the Track 4
additions table, it's redundant.

Each chunk: implement → full suite green → commit. Sysmon before paloalto/fortinet
isn't required but keeps the Track 2 field dependency available early.

## Verification per chunk

`python -m unittest discover -s tests` green, plus a manual
`python cli.py send sample_alerts/<new>.json` smoke test against a locally running
`python -m sift` to confirm the sample actually routes and scores.
