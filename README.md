# sift

**Transparent, self-hosted alert triage that explains every decision and learns from your analysts.**

[![CI](https://github.com/saiz123/Sift/actions/workflows/ci.yml/badge.svg)](https://github.com/saiz123/Sift/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License: Sustainable Use](https://img.shields.io/badge/license-Sustainable%20Use-orange)

SOC analysts drown in alerts — hundreds a day, most of them false alarms. Classic SOAR follows rigid playbooks that break on anything new; AI triage products are expensive, closed boxes that say *what* but never *why*. Analysts stop trusting them. Real threats stay buried.

sift is a small, opinionated answer to that gap:

- **It shows its work.** Every alert gets an itemised *receipt* — each signal, the points it added or removed, and a plain-English reason. An analyst can agree or overrule in five seconds.
- **It learns from you.** When an analyst marks an alert a false alarm, the rule that fired it is trusted a little less next time — automatically, visibly, no playbook to rewrite.
- **It speaks ATT&CK.** Alerts are tagged with MITRE ATT&CK technique IDs — from the source's own mapping when it has one, from a keyword table when it doesn't — and a `/metrics` page tracks volume, false-alarm rates, and your noisiest rules.
- **It runs anywhere.** Pure Python standard library. No `pip install`, no CDN, no web fonts. Clone and run — including on an air-gapped box.
- **No ongoing cost.** Every signal runs on data it already owns. No per-alert API fee, no AI subscription.

---

## Screenshots

Real captures of a running sift (demo data; regenerate with `python docs/capture_screenshots.py`).

**Dashboard** — alert feed with verdict badges, score columns, saved-view filters, and bulk-triage controls (reassign, snooze with a reason, real-threat/false-alarm) alongside a one-click CSV export of whatever's currently filtered.

![Dashboard](docs/screenshots/dashboard.png)

**Alert detail & receipt** — every scoring point explained, ATT&CK technique tags, one-click feedback, a snooze timer with an optional reason, and the alert's full audit history.

![Alert detail](docs/screenshots/alert-detail.png)

**Cases** — correlated alerts grouped by shared source user, source IP, or target.

![Cases](docs/screenshots/cases.png)

**Case detail** — status, assignee, and shared notes as first-class case state; closing applies a verdict to every current member. Shown here mid-guarantee: two new alerts arrived after this case was closed, and the banner makes it explicit they kept their own verdict instead of silently inheriting the case's — with a one-click, audited Reopen instead.

![Case detail](docs/screenshots/case-detail.png)

**Metrics** — alert volume by verdict, the false-alarm-rate trend of analyst decisions, the noisiest rules with the penalty each currently carries, and the most-seen ATT&CK techniques. Inline SVG, no chart library.

![Metrics](docs/screenshots/metrics.png)

---

## Quick start

You need Python 3.10 or newer. No other dependencies.

```bash
git clone https://github.com/saiz123/Sift.git
cd Sift
python cli.py serve
```

In another terminal, load the sample alerts:

```bash
python cli.py reset-demo
```

Open **http://127.0.0.1:8000/** — the dashboard shows 10 sample alerts across all three verdict buckets. Click any alert to see its full receipt.

Or send a single alert from the command line:

```bash
python cli.py send sample_alerts/real_attack.json
```

```
  verdict : ESCALATE   score: 93   (alert #1)
  receipt :
      +48  SIEM severity        —  Wazuh rule level 12 of 15
      +30  Critical asset       —  Target 'dc01' matches critical asset 'dc01'
      +15  Outside business hours  —  Activity at 03:00, outside 08:00-18:00
```

### Docker

```bash
docker compose up
```

The database is persisted to `./data/sift.db`. Override settings via the `environment:` block in `docker-compose.yml` or a `.env` file.

---

## Authentication

Authentication is **off by default** (zero friction on a fresh install). The moment you create a user account, the login page is enforced for all routes.

```bash
# Create your first admin account
python cli.py init-user

# Or specify a role upfront:
python cli.py init-user --role analyst
```

Roles are named bundles of *capabilities* (`view`, `triage`, `bulk`, `snooze`, `assign`, `manage_users`, `view_audit`):

| Role | What they can do |
|------|-----------------|
| `admin` | Everything — triage, assignment, user management, the `/audit` page |
| `analyst` | All triage operations plus claiming/assigning alerts |
| `read_only` | Dashboard and alert views only; write routes return 403 (and are audited) |

Per-user overrides (`extra_caps` / `denied_caps` on the users row) can grant or remove individual capabilities without inventing a new role — "an analyst who can't bulk-decide" is a data change.

Sessions are stored in the database **hashed** (a DB read yields no usable sessions), with a 24-hour absolute TTL (`SIFT_SESSION_HOURS`) and a 4-hour idle timeout (`SIFT_SESSION_IDLE_HOURS`, 0 disables). CSRF tokens are injected into every POST form automatically. Passwords are hashed with PBKDF2-HMAC-SHA256 at 600,000 iterations (`SIFT_PBKDF2_ITERATIONS`), stored self-describing so older hashes upgrade transparently on the next login. Five consecutive failures lock the account with exponential backoff (per-account, on top of the per-IP rate limit), and the login response never reveals whether a username exists or is locked.

### Managing users

After the first admin exists, everything else happens in the UI:

- **`/users`** (admins) — create accounts, change roles, reset passwords, deactivate/reactivate accounts, and manage visibility scopes. Role changes apply to live sessions immediately; a password reset signs that user out everywhere. The last *active* admin can't be demoted or deactivated, and you can't deactivate yourself.
- **`/account`** (everyone) — change your own password (requires the current one and ends all your sessions) and set your email for the [digest](#digest-email-periodic-not-per-event), if enabled.
- **`/audit`** (admins) — the full audit trail: sign-ins, verdicts, admin actions, access denials, with actor/action filters and pagination. `SIFT_AUDIT_RETENTION_DAYS` (default 365) purges older events at startup.

Retire accounts by **deactivating** them, not deleting: sessions end immediately, sign-in is refused, and audit history keeps its author. Hard delete is only offered on already-deactivated accounts. A locked-out admin recovers with `python cli.py reset-password <user> [--activate]`.

### Working as a team

- **Claim an alert** from its detail page (or **Claim all** on a case) so colleagues see who's on it. Ownership is soft: anyone with the `assign` capability can take over, and every takeover is audited with both names. Deciding an unassigned alert claims it retroactively (`SIFT_AUTO_ASSIGN_ON_VERDICT`).
- **`/me`** is your personal queue — open alerts assigned to you, oldest first — linked from the sidebar with a live count badge. Dashboard chips filter by **mine / unassigned**.
- **Visibility scopes** (optional, per user): admins can restrict a user to alerts matching `source` / `target` / `rule` substrings (OR across rows; no rows = sees everything). Scoped users can't view *or decide* out-of-scope alerts, so they can't move the learning loop for rules they can't see.
- **Analyst trust**: when one analyst's verdict is reversed by a colleague, that's an overturn against the original decider. Each analyst's contribution to a rule's false-alarm tally is weighted by the Wilson lower bound of their non-overturned rate — dampen-only (never above 1.0, floored at `SIFT_ANALYST_TRUST_FLOOR`, neutral until `SIFT_ANALYST_TRUST_MIN_DECISIONS` decisions). Weights are visible on `/users`, and every analyst sees their own number on `/me`. `SIFT_ANALYST_TRUST=0` turns it off.
- **Saved filters**: name and save your current dashboard filter (verdict, search, age, mine/unassigned) from the toolbar, then reapply it with one click from the same spot. Private per user — nobody sees another analyst's saved views. Re-saving under an existing name updates it in place.
- **Bulk actions**: select multiple alerts (dashboard or a case) and reassign them to any active user or snooze them with a shared reason, in one action — same select-all/keyboard-nav table used for bulk feedback, just a different button. `bulk` + `assign` / `bulk` + `snooze` capabilities gate each independently.
- **Export CSV**: the "Export CSV" button in the dashboard's top bar downloads exactly the alerts your current filter shows (verdict, search, age, mine/unassigned all apply), capped at `SIFT_EXPORT_MAX_ROWS` (default 50,000).

### The UI shell

- **Command palette** (`Ctrl/Cmd+K`, or the sidebar's Search button) jumps to any page, applies a queue filter, or live-searches alerts by rule/target/IP/user — same visibility scopes as the dashboard, backed by `GET /api/search`.
- **Light and dark themes** ship out of the box (follows the OS by default, toggle persists in `localStorage`) — no web fonts or CDN either way, so both render identically air-gapped.
- Press **`?`** anywhere for the keyboard-shortcuts reference; the sidebar collapses to icon-only on desktop and becomes a slide-out drawer on narrow screens.

### Reverse-proxy authentication (SSO escape hatch)

For teams that already front internal tools with an authenticating proxy (Authelia, Authentik, oauth2-proxy, nginx), sift can trust an identity header instead of its own login — **off by default**:

```bash
SIFT_TRUSTED_PROXY_HEADER=X-Remote-User \
SIFT_TRUSTED_PROXY_IPS=127.0.0.1/32 \
python cli.py serve
```

The header is honored **only** when the direct client IP of the request is inside `SIFT_TRUSTED_PROXY_IPS` — that IP pin is the entire security model. Threat model, read before enabling:

- Anyone who can reach sift's port *directly* from an allowlisted IP can impersonate any user by setting the header. Only enable when sift is reachable exclusively through the proxy (bind `SIFT_HOST` to localhost or a private interface).
- The proxy MUST strip or overwrite the identity header on inbound requests.
- `SIFT_PROXY_AUTO_CREATE=1` auto-provisions unknown header identities as `read_only` accounts (promote them on `/users`); leave it off to require pre-created accounts. Cookie login keeps working alongside.

Example nginx fragment:

```nginx
location / {
    auth_basic "sift";
    auth_basic_user_file /etc/nginx/htpasswd;
    proxy_set_header X-Remote-User $remote_user;
    proxy_pass http://127.0.0.1:8000;
}
```

Every action lands in the audit log (`user_created`, `user_role_changed`, `user_password_reset`, `user_deactivated`, `scope_added`, `access_denied`, …) and is visible on `/audit`.

---

## CLI reference

```
python cli.py serve              start the sift server
python cli.py send <file.json>   POST an alert file to a running sift
python cli.py init-db            initialise or migrate the database
python cli.py init-user          create a user account (interactive)
python cli.py reset-password U   reset user U's password (ends sessions, clears lockout; --activate)
python cli.py export             dump all alerts as JSON lines to stdout
python cli.py reset-demo         clear the DB and reload sample_alerts/
python cli.py eval <file.jsonl>  score a labeled dataset, report precision/recall
```

`send` auto-detects the source type from the JSON shape, so every sample alert works with the same command. Pass `--endpoint /webhook/wazuh` to override.

You can also run the server directly:

```bash
python sift.py          # same as cli.py serve
python -m sift          # same, package entry point
```

---

## How it works

```
   Alert ──POST──▶  /webhook/<source>
                         │
              normalize (flatten the JSON)
                         │
              score  (run every signal check)
                         │
     ┌─────────────────────┼─────────────────────┐
score < 20             20 – 59              score ≥ 60
  JUNK                  REVIEW               ESCALATE
auto-closed,        a human judges        look at this now
kept with reasons   when they can
```

Each alert passes through a set of independent **signals**. A signal either stays silent or adds one line to the receipt: a label, a point value, and a reason. The points sum to a score; the score picks the verdict.

### Scoring signals

| Signal | Points | Notes |
|--------|--------|-------|
| SIEM severity | `level × 4` | Source severity normalised to sift's 0-15 scale |
| Critical asset | +30 | Target matches a substring in `CRITICAL_ASSETS` |
| Malicious IP (AbuseIPDB) | +50 | Requires `ABUSEIPDB_KEY` |
| Threat-feed IP | +50 | abuse.ch Feodo Tracker / SSLBL / local blocklist — free, no key |
| Tor exit node | +15 | Not inherently malicious, scored separately |
| Malicious hash (VirusTotal) | +50 | Requires `VIRUSTOTAL_KEY` |
| Outside business hours | +15 | Activity outside `BUSINESS_START`–`BUSINESS_END` |
| New source for user | +25 | User seen before, but never from this IP |
| IP velocity | +35 (+20 bonus) | User alerted from 3+ distinct IPs within an hour — impossible-travel pattern, no GeoIP needed. Bonus if two of those IPs are separated by under `VELOCITY_MIN_GAP_MINUTES` |
| Rule activity spike | +10 | Rule firing well above its own historical average |
| Historically noisy rule | up to −45 | Scales with Wilson confidence interval on the FP rate (per-asset once enough data exists) |
| Duplicate flood | −20 | 50+ identical alerts from the same source in 24 h |
| LOLBin usage | +30 | Command line names a known "living-off-the-land" binary (PowerShell, certutil, mshta, ...) with a suspicious argument (encoded/hidden execution, download-and-run) |
| Possible DNS tunneling | +40 | A DNS query's leftmost label is long, high-entropy, and hyphen-free — looks like encoded payload data, not a hostname |
| Suspicious process lineage | +35 | A process was spawned by a parent that shouldn't normally spawn it — e.g. an Office app launching PowerShell |
| Allowlisted IP | −60 | Source IP is on your trusted list (plain address or CIDR) |
| Allowlisted user | −40 | Source user is on your trusted list |
| Allowlisted hash | −40 | File hash is on your trusted list |

Every weight lives in [`config.py`](config.py). Tune them to your environment.

### The learning loop

On the alert page, an analyst marks each alert **Confirm real threat** or **Mark false alarm**. sift keeps a per-rule tally and penalises noisy rules automatically:

```
First time a noisy rule fires:    REVIEW       (+20, no track record yet)
After 1 'false alarm' verdict:    barely moves (+20 − 9  = +11)
After 12 'false alarm' verdicts:  deep JUNK    (+20 − 34 = −14)
```

The penalty scales with the **lower bound of a Wilson confidence interval** on the false-positive rate — one early false-alarm barely moves the score, and the penalty firms up as more decisions come in. No arbitrary "wait for N observations" cliff.

Once a (rule, target) pair has `NOISY_RULE_MIN_PER_ASSET` or more of its own decisions, the penalty uses that pair's track record instead of the rule's global one — a rule noisy on one host doesn't quiet down everywhere.

### MITRE ATT&CK tagging

Every alert is tagged with ATT&CK technique IDs, shown as clickable chips on the receipt and returned in the webhook response. Tags never move the score — they translate the alert into the vocabulary your team (and your other tools) already speak. Three sources, in order of trust:

1. **The source's own mapping** — Wazuh `rule.mitre.id`, Elastic ECS `threat.technique.id`, Microsoft Graph `mitreTechniques`.
2. **Your mapping** — pin in-house rules to techniques via `ATTACK_RULE_MAP` in `config.py`.
3. **Keyword fallback** — a curated table of rule-description keywords ("brute force" → T1110, "mimikatz" → T1003, …), extendable via `ATTACK_EXTRA_KEYWORDS`.

### Metrics

`/metrics` answers "is sift actually helping?" with data it already has: alert volume per day stacked by verdict, the false-alarm rate of analyst decisions over time, the noisiest rules ranked by confirmed FP rate — including the exact Wilson penalty each carries right now — and the most-seen ATT&CK techniques. Everything renders as inline SVG from the SQLite database; there is no chart library, no CDN, and it works air-gapped like everything else.

### Measuring effectiveness

`python cli.py eval <file.jsonl>` scores a labeled dataset with the real engine — against a scratch database, so your production data is neither touched nor leaked into the result — and reports precision/recall/F1 at sift's two natural operating points:

```
  operating point        precision   recall      f1
  ESCALATE only             100.0%    50.0%   66.7%    (tp 3  fp 0  fn 3  tn 6)
  ESCALATE + REVIEW          83.3%    83.3%   83.3%    (tp 5  fp 1  fn 1  tn 5)

  SILENT MISSES — malicious alerts auto-closed as JUNK: 1
    line 12: [wazuh] 5402 — Successful sudo to root (score 16)
```

The number that matters most for an auto-closing tool gets its own section: **silent misses**, malicious alerts that landed in JUNK. Each line of the dataset is `{"raw": {...as the source sends it...}, "label": "malicious"|"benign"}` — source format is auto-detected, and alerts are inserted in file order so the stream-aware signals (duplicate flood, velocity, drift) behave as they would live. A starter dataset ships in [`eval/labeled_sample.jsonl`](eval/labeled_sample.jsonl); the real value comes from labeling a slice of your own alert history. `--json` emits the full report for CI or dashboards.

`--min-triage-recall <fraction>` turns this into a CI gate: exits 1 if the ESCALATE-or-REVIEW ("triage") recall falls below the threshold — the operating point that best answers "what will a human eventually see?" A dataset too small to compute recall never fails the build on its own. The project's own CI runs this against `eval/labeled_sample.jsonl` on every push (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

### Cases

Related alerts pile up fast — the same compromised account tripping three rules, or one host generating a dozen near-identical detections. `/cases` groups alerts that share a source user, source IP, or target within `CASE_WINDOW_HOURS`, once at least `CASE_MIN_ALERTS` share that value. The case rolls up to the highest verdict among its members; its page has the same bulk-feedback controls as the dashboard.

Membership is always computed live from the alerts themselves, but a case also carries its own lightweight state — **status, assignee, and notes** — created the first time anyone opens or acts on it. **Claim all** assigns the case and every current member to yourself in one action; **assign to…** does the same for any other active user, so an admin can hand a case off without claiming it first; the **notes** box is shared by the team; **Close case** applies a real-threat/false-alarm verdict to every current member and marks the case closed. That closed status is a snapshot, not a lock: an alert that lands in the same bucket afterward keeps its own scorer-assigned verdict — it never silently inherits the case's decision — and the page shows a **"new alerts since closed"** banner with a one-click **Reopen** (audited) rather than reopening automatically.

---

## Supported sources

| Webhook route | What to send |
|--------------|--------------|
| `POST /webhook/wazuh` | Wazuh JSON alert (from a custom integration script — see [Wazuh setup](#wiring-to-wazuh)) |
| `POST /webhook/suricata` | One Suricata `eve.json` line; non-`alert` event types are accepted but silently skipped |
| `POST /webhook/elastic` | Elastic Common Schema (ECS) document — from Kibana's webhook connector, Beats, or Logstash |
| `POST /webhook/guardduty` | AWS GuardDuty finding — from EventBridge or replayed from the console |
| `POST /webhook/m365` | Microsoft Graph Security API alert — Defender for Endpoint, Identity, Cloud Apps, or Sentinel |
| `POST /webhook/crowdstrike` | CrowdStrike Falcon `DetectionSummaryEvent` from the Event Streams API or a webhook |
| `POST /webhook/osquery` | osquery differential result — from Fleet or the osquery logger |
| `POST /webhook/ocsf` | OCSF (Open Cybersecurity Schema Framework) event — e.g. a Detection Finding from any OCSF-speaking producer; native `finding_info.attacks` MITRE data is used directly |
| `POST /webhook/azure_monitor` | Azure Monitor common alert schema — the Action-Group-webhook format used by KQL-based scheduled analytics rules (Sentinel *incidents* via the Graph Security API instead use `/webhook/m365`) |
| `POST /webhook/google_secops` | Google Security Operations (Chronicle) rule-detection webhook |
| `POST /webhook/zeek` | Zeek `notice.log` entry (JSON writer output) |
| `POST /webhook/sysmon` | Raw Sysmon EventID/EventData JSON (a custom collector or evtx→JSON conversion — Sysmon via Winlogbeat/ECS instead uses `/webhook/elastic`) |
| `POST /webhook/paloalto` | Palo Alto Networks PAN-OS THREAT log (JSON export via a log forwarding profile) |
| `POST /webhook/fortinet` | FortiGate UTM/IPS log (JSON via FortiAnalyzer or syslog JSON) |
| `POST /webhook/generic` | Any JSON — map fields to sift's schema via `GENERIC_FIELD_MAP` in `config.py`, no Python required |

Every source's severity is normalised onto sift's 0–15 scale, so all thresholds and signals work identically regardless of origin. The receipt's first line always explains the mapping, e.g. *"Suricata severity 1 (1=highest) → level 15 of 15"*.

Try all sources locally:

```bash
python cli.py send sample_alerts/real_attack.json
python cli.py send sample_alerts/suricata_alert.json
python cli.py send sample_alerts/elastic_alert.json
python cli.py send sample_alerts/guardduty_finding.json
python cli.py send sample_alerts/m365_alert.json
python cli.py send sample_alerts/crowdstrike_detection.json
python cli.py send sample_alerts/osquery_result.json
python cli.py send sample_alerts/ocsf_finding.json
python cli.py send sample_alerts/azure_monitor_alert.json
python cli.py send sample_alerts/google_secops_detection.json
python cli.py send sample_alerts/zeek_notice.json
python cli.py send sample_alerts/sysmon_event.json
python cli.py send sample_alerts/paloalto_threat.json
python cli.py send sample_alerts/fortinet_utm.json
python cli.py send sample_alerts/generic_alert.json
```

`cli.py send` auto-detects the right endpoint from each file's shape.

---

## Wiring to Wazuh

Wazuh delivers alerts to custom integrations via a Python wrapper script. Full setup in five minutes:

**1. Create the integration script**

Save this as `/var/ossec/integrations/custom-sift` on the Wazuh manager:

```python
#!/usr/bin/env python3
"""Wazuh → sift integration. Place at /var/ossec/integrations/custom-sift."""
import json, sys, urllib.request, urllib.error

SIFT_URL   = "http://YOUR_SIFT_HOST:8000/webhook/wazuh"
SIFT_TOKEN = ""   # set to your SIFT_WEBHOOK_TOKEN if configured

def main():
    alert_file = sys.argv[1]
    with open(alert_file, encoding="utf-8") as fh:
        body = fh.read().encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if SIFT_TOKEN:
        headers["X-Sift-Webhook-Token"] = SIFT_TOKEN
    req = urllib.request.Request(SIFT_URL, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read())
        print(f"sift: alert #{result['id']} scored {result['verdict']} ({result['score']})")
    except urllib.error.URLError as exc:
        print(f"sift: could not reach {SIFT_URL}: {exc}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
```

**2. Set permissions**

```bash
chmod 750 /var/ossec/integrations/custom-sift
chown root:ossec /var/ossec/integrations/custom-sift
```

**3. Add to `ossec.conf`**

Inside `<ossec_config>` on the Wazuh manager:

```xml
<integration>
  <name>custom-sift</name>
  <hook_url>http://YOUR_SIFT_HOST:8000/webhook/wazuh</hook_url>
  <level>3</level>
  <alert_format>json</alert_format>
</integration>
```

`<level>3` forwards everything — let sift's scoring decide what matters.

**4. Restart**

```bash
systemctl restart wazuh-manager
```

---

## Enrichment (optional)

Set API keys via environment variable or in a `.env` file (copy `.env.example` to get started):

```bash
ABUSEIPDB_KEY=...     # source-IP reputation (+50 on a hit)
VIRUSTOTAL_KEY=...    # file-hash reputation (+50 on a hit)
```

Lookups are cached in the database — the same IP or hash is never queried twice within its TTL.

### Free threat-intel feeds (no key required)

On by default. Checked against every incoming source IP:

| Feed | What it blocks |
|------|---------------|
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) | Known botnet C2 infrastructure |
| [abuse.ch SSLBL](https://sslbl.abuse.ch/) | IPs serving malicious SSL certificates |
| [Tor exit-node list](https://check.torproject.org/torbulkexitlist) | Known Tor exit nodes (scored lower — +15) |

Feeds are fetched over HTTPS and cached for `THREAT_FEED_REFRESH_HOURS` (default 12 h). If a feed is unreachable, sift falls back to the last cached copy — or skips the signal if it's never fetched one. Set `ENABLE_THREAT_FEEDS = False` in `config.py` to turn all feeds off.

For fully air-gapped use, point `SIFT_LOCAL_BLOCKLIST` at a local text file (one IP per line, `#` comments allowed):

```bash
export SIFT_LOCAL_BLOCKLIST=/etc/sift/blocklist.txt
```

---

## Outbound actions (optional)

All actions run on background threads with short timeouts — a slow or unreachable endpoint never blocks alert ingestion.

### Chat webhook (Slack / Mattermost / Discord)

```bash
export ESCALATE_WEBHOOK_URL=https://hooks.slack.com/services/...
```

Posts a short summary for every ESCALATE verdict:

```
sift ESCALATE — alert #3 (score 93)
Rule: 92052 — Credential dumping
Target: dc01  Source: 45.146.165.37
Top signals: SIEM severity (+48); Critical asset (+30); Outside business hours (+15)
```

### TheHive

```bash
export THEHIVE_URL=https://thehive.example.org
export THEHIVE_API_KEY=...
```

Creates a TheHive alert for every ESCALATE verdict, with the full receipt as the description and severity mapped from the score.

### ServiceNow

```bash
export SERVICENOW_INSTANCE=https://dev12345.service-now.com
export SERVICENOW_USER=sift-integration
export SERVICENOW_PASSWORD=...
export SERVICENOW_ASSIGNMENT_GROUP="Security Operations"   # optional
```

Opens a ServiceNow incident for every ESCALATE verdict. Urgency maps from the score (≥ 100 → Critical, ≥ 80 → High, else → Medium).

### Digest email (periodic, not per-event)

The three channels above fire once per ESCALATE, in real time. The digest is different: a periodic roundup of every new ESCALATE/REVIEW alert since the last one, mailed to each analyst who's set an email on `/account` — "what happened since I last checked", not a real-time alert.

```bash
export SIFT_DIGEST_ENABLED=1
export SIFT_DIGEST_INTERVAL_HOURS=24        # default 24
export SMTP_HOST=smtp.example.org
export SMTP_PORT=587                        # default 587 (STARTTLS)
export SMTP_USER=...
export SMTP_PASSWORD=...
export SMTP_FROM=sift@example.org
export SMTP_USE_TLS=1                       # 1 = STARTTLS (587), 0 = implicit TLS (465)
```

Off by default, and a no-op without `SMTP_HOST` set even if enabled. Each recipient's digest is scoped the same way their dashboard is — a scoped analyst never sees an alert their scope wouldn't otherwise show them. sift never bundles a mail server; point it at one you already run.

---

## Plugins

Extend sift without touching core: drop a `.py` file into `plugins/` and restart. A plugin's `register(sift)` function can add any combination of:

- **Signals** — new scoring checks, same contract as `sift/core/checks.py`
- **Normalizers** — new ingest sources at `/webhook/<yours>`, same contract as `sift/core/normalize.py`
- **Actions** — code that runs on every ESCALATE, after the built-in notifications

```python
def check_watchlist_user(alert, ctx):
    if alert.get("src_user") in {"badactor"}:
        return {"label": "Watchlisted user", "points": 40,
                "detail": f"'{alert['src_user']}' is on the local watchlist"}
    return None

def register(sift):
    sift.add_signal(check_watchlist_user)
```

A broken plugin is skipped with a warning at startup — it never takes sift down. The API and rules are in [`plugins/README.md`](plugins/README.md); three working examples (a signal, a normalizer for a custom alert format, an escalation log-file action) live in [`examples/plugins/`](examples/plugins/). Plugins are arbitrary Python running with sift's privileges: only install code you have read and trust.

---

## Configuration

Everything tunable is in [`config.py`](config.py). The main dials:

| Setting | Default | What it does |
|---------|---------|--------------|
| `JUNK_BELOW` | 20 | Score below this → JUNK |
| `ESCALATE_AT` | 60 | Score at or above this → ESCALATE |
| `WEIGHTS` | *(dict)* | Points per signal — the primary tuning surface |
| `CRITICAL_ASSETS` | *(list)* | Substrings matched against alert target |
| `ALLOWLIST_IPS` | *(list)* | Trusted IPs or CIDR ranges |
| `ALLOWLIST_USERS` | *(list)* | Trusted usernames (e.g. service accounts) |
| `ALLOWLIST_HASHES` | *(list)* | Trusted file hashes (e.g. internal tools) |
| `BUSINESS_START/END` | 8, 18 | Local business hours (24-h clock) |
| `CASE_WINDOW_HOURS` | 4 | How recent alerts must be to group into a case |
| `CASE_MIN_ALERTS` | 2 | Minimum alerts sharing a field to form a case |
| `EXPORT_MAX_ROWS` | 50000 | Hard cap on rows returned by `GET /export.csv` (`SIFT_EXPORT_MAX_ROWS` env var) |
| `VELOCITY_WINDOW_HOURS` | 1 | Window for impossible-travel IP-count check |
| `VELOCITY_IP_THRESHOLD` | 3 | Distinct source IPs in that window → flag |
| `NOISY_RULE_CONFIDENCE_Z` | 1.96 | Wilson interval z-score (higher = slower to penalise) |
| `NOISY_RULE_MIN_PER_ASSET` | 3 | Decisions before per-asset track record kicks in |
| `ENABLE_THREAT_FEEDS` | True | Toggle all bulk IP feed checks |
| `THREAT_FEED_REFRESH_HOURS` | 12 | How often to re-fetch feeds |
| `GENERIC_FIELD_MAP` | *(dict)* | Dotted-path field map for `/webhook/generic` |
| `SESSION_MAX_HOURS` | 24 | Login session TTL (`SIFT_SESSION_HOURS` env var) |
| `ENABLE_PLUGINS` | True | Toggle plugin loading |
| `PLUGINS_DIR` | `plugins` | Where plugins are loaded from (`SIFT_PLUGINS_DIR` env var) |
| `ENABLE_ATTACK_TAGGING` | True | Toggle MITRE ATT&CK technique tagging |
| `ATTACK_RULE_MAP` | *(dict)* | Pin rule IDs to technique IDs (`{"100002": ["T1110"]}`) |
| `ATTACK_EXTRA_KEYWORDS` | *(dict)* | Extra description keywords → technique ID |

Edit `config.py`, save, restart sift.

### Storage backend

sift stores everything in a single SQLite file by default — zero dependencies,
nothing to run. Teams whose alert volume outgrows SQLite's single-writer
contention can switch to PostgreSQL; SQLite stays the default.

| Env var | Default | What it does |
|---------|---------|--------------|
| `SIFT_STORAGE` | `sqlite` | Storage backend: `sqlite` or `postgres` |
| `SIFT_DB` | `sift.db` | SQLite database file path |
| `SIFT_DB_DSN` | *(empty)* | PostgreSQL connection string (required for `postgres`) |

#### PostgreSQL (optional)

The `postgres` backend needs the psycopg driver, installed via the extra:

```bash
pip install 'sift-triage[postgres]'
```

Point sift at your database and select the backend:

```bash
export SIFT_STORAGE=postgres
export SIFT_DB_DSN=postgresql://user:pass@localhost:5432/sift
python -m sift          # migrations run automatically on startup
```

To try it locally with Docker:

```bash
docker run -d --name sift-pg -p 5432:5432 -e POSTGRES_PASSWORD=sift postgres:16
export SIFT_STORAGE=postgres
export SIFT_DB_DSN=postgresql://postgres:sift@localhost:5432/postgres
```

The schema and its migrations are created automatically on first startup. SQLite
remains fully supported and requires none of this.

---

## Project layout

```
sift.py                    thin launcher (python sift.py or python -m sift)
cli.py                     CLI: serve / send / init-db / init-user / export / reset-demo
config.py                  every tuning dial and optional integration key
notify.py                  outbound: Slack/Discord chat webhook, TheHive, ServiceNow
send_sample.py             legacy helper (cli.py send is preferred)

sift/
  server.py                ThreadingHTTPServer setup, main()
  routes.py                Handler class, do_GET / do_POST routing, auth helpers
  plugins.py               plugin loader: signals / normalizers / actions from plugins/
  __main__.py              python -m sift entry point

  core/
    normalize.py           raw alert JSON → flat internal dict (8 source formats)
    checks.py              individual signals — each returns one receipt line or nothing
    scorer.py              gather context, run checks, sum to score + verdict
    attack.py              MITRE ATT&CK technique tagging (native IDs + keyword fallback)
    evaluate.py            detection-effectiveness evaluation (cli.py eval)
    enrich.py              AbuseIPDB / VirusTotal lookups + free bulk IP threat feeds
    enrichment.py          durable background worker: drains the enrichment queue
    digest.py              background worker: periodic ESCALATE/REVIEW email digest (opt-in)

  storage/
    db.py                  storage façade: policy over a pluggable backend (Wilson/trust math,
                            verdict semantics, scope/audit) — SQLite is the zero-config default
    sqlite_backend.py      SQLite-specific SQL + migrations
    postgres_backend.py    Postgres-specific SQL + migrations (opt-in, lazy psycopg import)
    _queries.py            dialect-portable SQL shared by both backends

  ui/
    views.py               dashboard, alert detail, cases, metrics, users, login page

  handlers/
    dashboard.py           GET /  /alert/<id>  /cases  /case/<dim>/<val>  /metrics
    webhooks.py            POST /webhook/<source>
    feedback.py            POST /feedback  /snooze  /unsnooze  /bulk-feedback  /bulk-assign  /bulk-snooze
                            /case/<dim>/<val>/claim  /assign  /notes  /close  /reopen  /login  /logout
    users.py               GET/POST /users*  /account*  (including /account/email) — admin + self-service accounts
    saved_filters.py       POST /saved-filters  /saved-filters/<id>/delete
    export.py              GET /export.csv

tests/
  test_normalize_wazuh.py         normalizer tests, one file per source
  test_normalize_suricata.py      (Suricata, CrowdStrike, osquery, Elastic, GuardDuty,
  test_normalize_*.py             M365, OCSF, generic, Azure Monitor, Google SecOps,
                                   Zeek, Sysmon, Palo Alto, Fortinet — 6 added in Phase 3)
  test_checks.py               68 signal / scoring unit tests
  test_scorer.py               17 scorer integration tests
  test_db_feedback.py          14 database feedback / audit-log tests
  test_webhook_ingest.py       11 end-to-end HTTP round-trip tests
  test_attack_metrics.py       23 ATT&CK tagging + metrics query tests
  test_plugins.py              12 plugin loader / isolation tests
  test_users.py                14 user-management HTTP round-trip tests
  test_evaluate.py              8 eval-harness tests
  test_cli_eval.py              4 eval CI-gate tests (--min-triage-recall)
  test_saved_filters.py        12 saved-filter db + HTTP round-trip tests
  test_bulk_actions.py         17 bulk reassign / snooze / CSV export tests
  test_case_triage.py          23 case entity + claim/assign/notes/close/reopen tests
  test_digest.py                18 digest state/build/render + smtplib-mocked send tests

plugins/                   drop .py plugin files here (see plugins/README.md)
examples/plugins/          working example plugins: signal, normalizer, action
eval/                      labeled starter dataset for cli.py eval
sample_alerts/             one JSON file per source, covers JUNK / REVIEW / ESCALATE
docs/
  screenshots/             real UI captures (regenerate with python docs/capture_screenshots.py)
```

---

## Development

**Run the tests**

```bash
python -m unittest discover -s tests -v
```

512 tests, zero external dependencies. The CI matrix covers Python 3.10, 3.11, and 3.12.

**Regenerate screenshots**

```bash
python docs/capture_screenshots.py
```

Seeds a scratch database with demo data, serves sift locally, and captures the README screenshots with headless Chrome — real renders, not mockups.

**Add a new source**

The no-code-change way: write a normalizer plugin (see [`examples/plugins/acme_normalizer.py`](examples/plugins/acme_normalizer.py)) and drop it in `plugins/`.

To add one to core:

1. Add a `normalize_<source>(raw)` function to `sift/core/normalize.py` — return `None` to skip, or a flat dict with the standard keys.
2. Add the normalizer to `WEBHOOK_NORMALIZERS` in `sift/handlers/webhooks.py`.
3. Add a sample alert to `sample_alerts/`.
4. Add test cases to `tests/test_normalize_suricata.py` (or a new test file).

Nothing else needs to know which source an alert came from.

---

## Honest limitations

- **Triage, not detection.** sift prioritises alerts your SIEM already produces; it doesn't find new ones.
- **Intentionally simple scoring.** Rule-based and fully auditable — but quality depends on good weights and an active feedback habit.
- **JUNK closes, never deletes.** Every alert and its receipt is retained, so a wrong auto-close is always recoverable.
- **SQLite + stdlib HTTP.** Fine for a team's volume. Not designed for a global MSSP firehose.
- **Tenant isolation by process, not by WHERE clause.** Run one sift per team/customer — separate DB file, separate port, separate learning loop. It's a `python cli.py serve` and a directory. An MSSP-style shared multi-tenant instance is out of scope by design.

---

## Roadmap

Every milestone is held to the same bar: **no AI model, no third-party API required, no ongoing cost**. Self-hosted infrastructure you already run (TheHive, ServiceNow) is fair game; sift talks to it, never depends on it.

| Version | Feature | Status |
|---------|---------|--------|
| v1.0 | Core: scoring engine, Wazuh, learning loop, Slack webhook | ✅ Shipped |
| v1.1 | M365/Graph source, IP velocity, TheHive, per-asset noisy-rule | ✅ Shipped |
| v1.2 | Alert correlation / cases view | ✅ Shipped |
| v1.3 | Free bulk threat-intel feeds (Feodo Tracker, SSLBL, Tor) | ✅ Shipped |
| v1.4 | CrowdStrike + osquery sources, auth + roles, package split, CI, Docker, ServiceNow | ✅ Shipped |
| v1.5 | Metrics dashboard (alert volume over time, top noisy rules, FP rate trends) | ✅ Shipped |
| v1.6 | MITRE ATT&CK technique tagging, Sustainable Use License, pip packaging | ✅ Shipped |
| v1.7 | Plugin architecture: signal / normalizer / outbound-action interfaces for community extensions | ✅ Shipped |
| v1.8 | OCSF ingest, in-app user management, audit timeline, pagination | ✅ Shipped |
| v1.9 | Detection-effectiveness eval harness — precision/recall on labeled datasets | ✅ Shipped |
| v1.10 | Multi-user architecture: assignment & /me, capabilities, visibility scopes, analyst trust, /audit, auth hardening, proxy SSO | ✅ Shipped |
| v2.0 | Pluggable storage: Postgres production backend (SQLite stays the zero-config default) | ✅ Shipped |

Contributions welcome — the codebase is small on purpose so a new signal or a new source is an afternoon, not a project.

---

## License

sift is [**fair-code**](https://faircode.io), distributed under the
[**Sustainable Use License**](LICENSE.md) (the same license model as n8n,
based on the Elastic License 2.0 lineage).

In plain terms:

- **Free to use, modify, and self-host** for your own internal business
  purposes or any non-commercial / personal use — individuals, companies,
  homelabs, air-gapped SOCs, all of it.
- **Free to redistribute** for non-commercial purposes, free of charge.
- **Not allowed:** reselling sift, or offering it to third parties as a paid
  product or hosted service, without a commercial license.

The source is open to read, audit, and extend — which for a triage tool whose
whole argument is *transparency*, is the point. If you want to build a
commercial offering on sift (e.g. an MSSP service or managed hosting), open
an issue to talk about a commercial license.

Versions up to and including v1.4 were released under MIT and remain MIT.
