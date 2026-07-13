# Changelog

All notable changes to sift are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/); versions follow
[semantic versioning](https://semver.org/).

## [1.9.0] — 2026-07-12

### Added
- **Detection-effectiveness eval harness** (`python cli.py eval <file.jsonl>`).
  Scores a labeled dataset with the real engine against a scratch database
  and reports precision/recall/F1 at both operating points (ESCALATE-only and
  ESCALATE+REVIEW), plus the stat that matters most for an auto-closing tool:
  silent misses — malicious alerts that landed in JUNK. Source format is
  auto-detected per line; alerts are inserted in file order so stream-aware
  signals behave as they would live. Starter dataset in
  `eval/labeled_sample.jsonl`; `--json` for CI use.

### Fixed
- `reset-demo` now initialises the database on a fresh install, and routes
  each sample through source auto-detection — previously every non-Wazuh
  sample was silently misparsed by the wazuh normalizer (which accepts any
  dict) because samples were tried against normalizers in a fixed order.

## [1.8.0] — 2026-07-12

### Added
- **OCSF ingest** (`POST /webhook/ocsf`) for Open Cybersecurity Schema
  Framework events (e.g. Detection Findings): severity_id 0-6 scaled onto
  sift's 0-15 range, src_endpoint/actor/device extraction with evidence
  fallbacks, and native MITRE ATT&CK technique IDs read directly from
  `finding_info.attacks`. `cli.py send` auto-detects the format.
- **In-app user management.** `/users` (admins): create accounts, change
  roles, reset passwords, delete users — with guard rails (the last admin
  can't be demoted or deleted; you can't delete yourself; password resets end
  that user's sessions; role changes apply to live sessions immediately).
  `/account` (everyone): change your own password. All actions audited.
- **Audit timeline on the alert page** — every event in the alert's life
  (received, scored, analyst decisions, snoozes, notifications sent/failed)
  rendered from the existing audit log.
- **Dashboard pagination** (50 per page) preserving active filters.
- Inline SVG favicon; navigation links for Users/Account in the masthead.

## [1.7.0] — 2026-07-12

### Added
- **Plugin architecture.** Drop a `.py` file into `plugins/` (or
  `SIFT_PLUGINS_DIR`) and its `register(sift)` function can add scoring
  signals, ingest normalizers (new `/webhook/<source>` routes), and outbound
  actions that run on every ESCALATE — the same three contracts core uses.
  Broken plugins are skipped with a warning and rolled back, never a crash;
  built-in routes cannot be shadowed. Developer guide in `plugins/README.md`,
  three working examples in `examples/plugins/`, 12 loader tests (135 total).

## [1.6.0] — 2026-07-12

### Added
- **MITRE ATT&CK technique tagging.** Every alert is tagged with ATT&CK
  technique IDs, shown as linked chips on the receipt, returned in the
  webhook response, and printed by `cli.py send`. IDs come from the source
  alert itself when present (Wazuh `rule.mitre.id`, Elastic ECS
  `threat.technique.id`, Microsoft Graph `mitreTechniques`), then from
  `ATTACK_RULE_MAP` in `config.py`, then from a built-in keyword scan of the
  rule description (`ATTACK_EXTRA_KEYWORDS` extends it). Tags never change
  the score.
- `pyproject.toml` — installable with `pip install .`, exposes a `sift`
  console command. Still zero runtime dependencies.
- `SECURITY.md` with a private reporting channel and a deployment hardening
  checklist.

### Changed
- **License changed from MIT to the Sustainable Use License** (fair-code,
  modeled on n8n's SUL 1.0 / Elastic License 2.0 lineage). Free to use,
  modify, and self-host for internal business and non-commercial purposes;
  reselling sift as a competing service or product requires a commercial
  license. Versions up to and including v1.4 remain MIT.

## [1.5.0] — 2026-07-12

### Added
- **Metrics dashboard** at `/metrics`: alert volume per day stacked by
  verdict, false-alarm-rate trend of analyst decisions, the noisiest rules
  ranked by confirmed false-positive rate (with the live Wilson penalty each
  one currently carries), and top ATT&CK techniques — all rendered as inline
  SVG, no chart library, no CDN.

## [1.4.0]

### Added
- CrowdStrike Falcon and osquery ingest sources.
- Authentication with roles (admin / analyst / read_only), sessions, CSRF
  protection, and login rate limiting.
- Package split (`sift/` core, storage, ui, handlers), CI pipeline, Docker
  image and compose file, ServiceNow outbound.

## [1.3.0]

### Added
- Free bulk threat-intel feeds: abuse.ch Feodo Tracker, abuse.ch SSLBL, Tor
  exit-node list, and a local blocklist file for air-gapped use.

## [1.2.0]

### Added
- Alert correlation: `/cases` groups alerts sharing a user, source IP, or
  target within a time window, with bulk feedback.

## [1.1.0]

### Added
- Microsoft 365 / Graph Security source, IP-velocity signal, TheHive
  outbound, per-asset noisy-rule track records.

## [1.0.0]

### Added
- Core scoring engine with itemised receipts, Wazuh ingest, the
  learning loop (Wilson-confidence noisy-rule penalty), Slack/Discord
  webhook notifications.
