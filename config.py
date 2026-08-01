"""
sift configuration — this is the file you tune.

Everything that decides how alerts are scored lives here in plain numbers and
lists, so you can change behaviour without touching the engine. Edit, save,
restart sift. Nothing here is secret except the optional API keys, which are
read from the environment (or a local .env file) instead.
"""

import os
import secrets as _secrets

# ---------------------------------------------------------------------------
# Verdict thresholds
# An alert's signals are summed into a single score. The score lands it in one
# of three buckets:
#
#     score < JUNK_BELOW      -> "JUNK"      (auto-closed, but kept with reasons)
#     score >= ESCALATE_AT    -> "ESCALATE"  (a human should look now)
#     anything in between     -> "REVIEW"    (a human should judge when able)
# ---------------------------------------------------------------------------
JUNK_BELOW = 20
ESCALATE_AT = 60

# ---------------------------------------------------------------------------
# Signal weights — how many points each signal adds (+) or removes (-).
# These are the dials you'll turn most often as you learn your environment.
# ---------------------------------------------------------------------------
WEIGHTS = {
    # Trust the source's own severity as a baseline: points = level * multiplier,
    # where level is the alert's severity normalised onto sift's 0-15 scale
    # (see normalize.py — every source maps its own scale onto this one).
    # A rule at level 12 contributes 12 * 4 = 48 points, regardless of
    # whether it came from Wazuh, Suricata, Elastic, GuardDuty, or a generic
    # source.
    "severity_multiplier": 4,

    # Source IP flagged as malicious by AbuseIPDB (needs ABUSEIPDB_KEY).
    "bad_ip": 50,

    # File hash flagged as malicious by VirusTotal (needs VIRUSTOTAL_KEY).
    "bad_hash": 50,

    # Source IP appears on a known-malicious IP feed (abuse.ch Feodo Tracker,
    # abuse.ch SSLBL, or your local blocklist) — confirmed bad infrastructure,
    # no API key needed. See THREAT_FEEDS.
    "threat_feed_ip": 50,

    # Source IP is a known Tor exit node. Not inherently malicious — plenty of
    # legitimate privacy-conscious traffic comes from Tor — but worth a second
    # look in most enterprise contexts, so it's scored lower than a confirmed
    # bad-infrastructure hit.
    "tor_exit_node": 15,

    # The alert fired on an asset you marked critical (see CRITICAL_ASSETS).
    "critical_asset": 30,

    # The activity happened outside business hours.
    "off_hours": 15,

    # This user has alerts in sift's history, but never from this source IP —
    # could be a new device, could be a stolen credential used elsewhere.
    "new_source_for_user": 25,

    # This user has alerted from VELOCITY_IP_THRESHOLD+ different source IPs
    # within VELOCITY_WINDOW_HOURS — classic impossible-travel / shared- or
    # stolen-credential pattern, derived purely from sift's own history (no
    # GeoIP database needed).
    "velocity": 35,

    # Bonus added on top of "velocity" when two of those distinct-IP alerts
    # are separated by less than VELOCITY_MIN_GAP_MINUTES — the tighter the
    # gap, the less plausible real travel becomes, regardless of raw IP count.
    "velocity_rapid_switch_bonus": 20,

    # The source IP is on your trusted allowlist — strong pull toward junk.
    "allowlisted_ip": -60,

    # The source user is on your trusted allowlist (e.g. a known service
    # account) — strong pull toward junk.
    "allowlisted_user": -40,

    # The file hash is on your trusted allowlist (e.g. a known-good internal
    # tool) — strong pull toward junk.
    "allowlisted_hash": -40,

    # Maximum penalty for a rule that is historically almost always a false
    # alarm. The actual penalty scales with the rule's false-positive rate,
    # so a rule wrong 90% of the time gets ~90% of this.
    "noisy_rule_max_penalty": -45,

    # Many identical alerts (same rule + same source) seen recently — usually
    # a scanner or a misconfiguration, not an incident.
    "duplicate_flood": -20,

    # This rule has fired well above its own historical average recently —
    # a behavioural change worth a second look, whether that's the rule
    # turning noisy or a real incident causing a burst.
    "rule_drift": 10,

    # Command line names a known "living-off-the-land" binary together with a
    # suspicious argument pattern (encoded/hidden execution, download-and-run).
    # See LOLBIN_BINARIES / LOLBIN_SUSPICIOUS_ARGS.
    "lolbin": 30,

    # A DNS query's leftmost label looks like encoded payload data rather than
    # a hostname — long and high-entropy. See DNS_ENTROPY_THRESHOLD /
    # DNS_QUERY_MIN_LEN.
    "dns_tunneling": 40,

    # A process was spawned by a parent that shouldn't normally spawn it — an
    # Office/PDF/browser app launching a script interpreter or LOLBin, the
    # classic malicious-macro/social-engineering pattern. See
    # SUSPICIOUS_LINEAGE / OFFICE_OR_BROWSER_PARENTS.
    "process_lineage": 35,
}

# ---------------------------------------------------------------------------
# Assets whose compromise matters most. Matched as a case-insensitive
# substring against the alert's target (the agent/host the alert fired on).
# ---------------------------------------------------------------------------
CRITICAL_ASSETS = [
    "dc01", "dc02", "domain-controller",
    "vault", "prod-db", "jump-host",
]

# ---------------------------------------------------------------------------
# Source IPs you trust. Plain addresses or CIDR ranges both work.
# ---------------------------------------------------------------------------
ALLOWLIST_IPS = [
    "203.0.113.10",      # example: the office static IP
    "198.51.100.0/24",   # example: a trusted partner range
]

# ---------------------------------------------------------------------------
# Usernames you trust even when they trigger noisy rules — e.g. service
# accounts or scanners that legitimately do unusual things. Case-insensitive.
# ---------------------------------------------------------------------------
ALLOWLIST_USERS = [
    # "svc-backup",
    # "vuln-scanner",
]

# ---------------------------------------------------------------------------
# File hashes you trust — e.g. an internal tool that AV/EDR sometimes flags.
# Any algorithm (md5/sha1/sha256), matched case-insensitively.
# ---------------------------------------------------------------------------
ALLOWLIST_HASHES = [
    # "44d88612fea8a8f36de82e1278abb02f",
]

# ---------------------------------------------------------------------------
# Local business hours, 24-hour clock, in the server's local time.
# Used by the off-hours signal.
# ---------------------------------------------------------------------------
BUSINESS_START = 8
BUSINESS_END = 18

# ---------------------------------------------------------------------------
# Duplicate-flood detection.
# If at least DUPLICATE_FLOOD_COUNT alerts with the same rule + source have
# arrived within the last DUPLICATE_WINDOW_HOURS, treat this as noise.
# ---------------------------------------------------------------------------
DUPLICATE_WINDOW_HOURS = 24
DUPLICATE_FLOOD_COUNT = 50

# How conservatively to read a rule's false-positive track record. The noisy-
# rule penalty is scaled by the lower bound of a Wilson confidence interval on
# the false-positive rate, not the raw rate — so one early false positive
# barely moves the score, and the penalty firms up as decisions accumulate.
# Higher = more conservative (slower to penalise). 1.96 ~= 95% confidence.
NOISY_RULE_CONFIDENCE_Z = 1.96

# Per-asset noisy-rule tuning. Once a (rule, target) pair has at least this
# many analyst decisions, the noisy-rule penalty is computed from that pair's
# own track record instead of the rule's global one — a rule that's noisy on
# one asset doesn't quiet down everywhere, and vice versa.
NOISY_RULE_MIN_PER_ASSET = 3

# A user needs at least this many prior alerts before "never seen from this
# IP" is meaningful. Stops every user's very first alert from being flagged.
MIN_OBSERVATIONS_FOR_USER_HISTORY = 3

# ---------------------------------------------------------------------------
# Velocity (impossible-travel style, without a GeoIP database).
#
# If a single user shows up in alerts from VELOCITY_IP_THRESHOLD or more
# distinct source IPs within VELOCITY_WINDOW_HOURS, that's the same shape of
# anomaly "impossible travel" rules look for — just measured in IP diversity
# over time instead of geographic distance.
#
# Refinement: IP count alone treats "3 IPs across an hour" the same as "3 IPs
# in 90 seconds," but the second is far more implausible. If two of those
# alerts (from different IPs) land within VELOCITY_MIN_GAP_MINUTES of each
# other, a bonus is added on top — still pure IP-set/timestamp math, no GeoIP.
# ---------------------------------------------------------------------------
VELOCITY_WINDOW_HOURS = 1
VELOCITY_IP_THRESHOLD = 3
VELOCITY_MIN_GAP_MINUTES = 10

# ---------------------------------------------------------------------------
# Rule drift.
#
# If a rule has fired DRIFT_SPIKE_MULTIPLIER times (or more) its own
# historical average within the last DRIFT_WINDOW_HOURS, that's a change in
# behaviour worth flagging — whether it's the rule turning noisy or a real
# incident generating a burst of alerts. DRIFT_MIN_LIFETIME_ALERTS is how many
# total alerts a rule needs before a historical average is meaningful.
# ---------------------------------------------------------------------------
DRIFT_WINDOW_HOURS = 24
DRIFT_SPIKE_MULTIPLIER = 3
DRIFT_MIN_LIFETIME_ALERTS = 5

# ---------------------------------------------------------------------------
# LOLBin ("living-off-the-land binary") detection.
#
# Flags a command line that both names one of these binaries — legitimate
# Windows tools frequently abused to download, decode, or execute payloads
# while evading AV signature matches — AND carries one of the suspicious
# argument patterns. Requiring both keeps ordinary, benign use of e.g.
# powershell.exe from tripping the signal on its own.
# ---------------------------------------------------------------------------
LOLBIN_BINARIES = [
    "powershell.exe", "certutil.exe", "mshta.exe", "rundll32.exe",
    "regsvr32.exe", "bitsadmin.exe", "wmic.exe", "cscript.exe",
    "wscript.exe", "msbuild.exe", "installutil.exe",
]
LOLBIN_SUSPICIOUS_ARGS = [
    "-enc", "-encodedcommand", "-nop", "-windowstyle hidden",
    "downloadstring", "iex", "frombase64string", "/i:http",
    "bitsadmin /transfer",
]

# ---------------------------------------------------------------------------
# DNS-tunneling detection.
#
# Legitimate hostnames are short, low-entropy, and dictionary-ish; tunneling
# tools (iodine, dnscat2, and friends) stuff base32/base64/hex-encoded payload
# data into the leftmost DNS label, which reads as long and high-entropy.
# Query length, label entropy, and a hyphen/underscore-free label (real
# encoding alphabets never use either — see check_dns_tunneling) must all
# line up together; any one alone isn't enough.
# ---------------------------------------------------------------------------
DNS_ENTROPY_THRESHOLD = 3.5   # bits/char, over the leftmost label
DNS_QUERY_MIN_LEN = 40        # total query length, dots included

# ---------------------------------------------------------------------------
# Process-lineage anomaly detection.
#
# Two patterns, matched case-insensitively as substrings against a process's
# image path: SUSPICIOUS_LINEAGE is specific (parent, child) pairs that are
# well-known malicious-macro/social-engineering combinations by themselves;
# OFFICE_OR_BROWSER_PARENTS backs a more general rule — any of these parents
# spawning a known LOLBin (see LOLBIN_BINARIES) is suspicious even for a
# (parent, child) pair not explicitly listed below.
# ---------------------------------------------------------------------------
SUSPICIOUS_LINEAGE = [
    ("winword.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe"),
    ("outlook.exe", "wscript.exe"),
    ("acrobat.exe", "cmd.exe"),
    ("chrome.exe", "powershell.exe"),
]
OFFICE_OR_BROWSER_PARENTS = [
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "acrobat.exe", "acrord32.exe",
    "chrome.exe", "firefox.exe", "msedge.exe",
]

# ---------------------------------------------------------------------------
# Case correlation.
#
# Alerts that share a source user, source IP, or target within the last
# CASE_WINDOW_HOURS are grouped into a "case" on the /cases page once at
# least CASE_MIN_ALERTS of them share that value — a burst of related
# activity worth triaging together rather than one alert at a time.
# ---------------------------------------------------------------------------
CASE_WINDOW_HOURS = 4
CASE_MIN_ALERTS = 2

# ---------------------------------------------------------------------------
# CSV export (GET /export.csv).
#
# A hard cap, not true pagination — the export is meant for "the queue I'm
# looking at right now", not a full-history dump. Rows exclude raw_json/
# receipt_json, so even at the cap this stays a few MB.
# ---------------------------------------------------------------------------
EXPORT_MAX_ROWS = int(os.environ.get("SIFT_EXPORT_MAX_ROWS", "50000"))

# ---------------------------------------------------------------------------
# MITRE ATT&CK technique tagging.
#
# Alerts are tagged with ATT&CK technique IDs (T1110, T1003, ...) shown on the
# receipt and the alert facts. Tags never change the score. IDs come from the
# source alert itself when it carries them (Wazuh rule.mitre.id, Elastic ECS
# threat.technique.id, Microsoft Graph mitreTechniques), then from
# ATTACK_RULE_MAP below, then from a keyword scan of the rule description
# (see sift/core/attack.py for the built-in keyword table).
# ---------------------------------------------------------------------------
ENABLE_ATTACK_TAGGING = True

# Pin your own rules to techniques when their descriptions say nothing useful:
#     ATTACK_RULE_MAP = {"100002": ["T1110"], "100014": ["T1059.001", "T1105"]}
ATTACK_RULE_MAP = {}

# Extra description keywords -> technique ID, merged over the built-in table:
#     ATTACK_EXTRA_KEYWORDS = {"our vpn anomaly": "T1078"}
ATTACK_EXTRA_KEYWORDS = {}

# ---------------------------------------------------------------------------
# Generic source (POST /webhook/generic).
#
# Map sift's flat alert fields onto dotted paths into *your* tool's JSON, so
# any alerting tool can be wired up without writing a Python normaliser. A
# path of "alert.severity" reads raw["alert"]["severity"]; leave a field
# pointing at "" or remove it if your tool has no equivalent.
#
# "severity" is read as a raw number and scaled onto sift's 0-15 range using
# "severity_max" as the top of your tool's scale — e.g. 10 for a 0-10 scale,
# 100 for a 0-100 risk score, 8.9 for AWS GuardDuty's scale.
# ---------------------------------------------------------------------------
GENERIC_FIELD_MAP = {
    "rule_id": "alert.id",
    "rule_desc": "alert.name",
    "src_ip": "source.ip",
    "src_user": "user.name",
    "target": "host.name",
    "file_hash": "file.hash.sha256",
    "timestamp": "timestamp",
    "severity": "alert.severity",
    "severity_max": 10,
}

# ---------------------------------------------------------------------------
# Plugins.
#
# Drop a .py file into PLUGINS_DIR and sift loads it at startup. A plugin
# registers new scoring signals, ingest normalizers, and outbound actions
# through a register(sift) function — see plugins/README.md for the API and
# examples/plugins/ for working examples. A broken plugin is skipped with a
# warning, never a crash.
#
# Plugins are arbitrary Python running with sift's privileges — only install
# code you have read and trust.
# ---------------------------------------------------------------------------
ENABLE_PLUGINS = True
PLUGINS_DIR = os.environ.get("SIFT_PLUGINS_DIR", "plugins")

# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
HOST = os.environ.get("SIFT_HOST", "127.0.0.1")
PORT = int(os.environ.get("SIFT_PORT", "8000"))
DB_PATH = os.environ.get("SIFT_DB", "sift.db")
MAX_BODY_BYTES = 1 << 20  # 1 MB webhook body cap

# ---------------------------------------------------------------------------
# Storage backend. "sqlite" (default) keeps sift zero-dependency and
# clone-and-run — the single-file DB at DB_PATH. "postgres" is opt-in for teams
# whose alert volume outgrows single-file write contention; it needs a DSN in
# SIFT_DB_DSN and the psycopg driver (imported only when selected, so the
# default path never requires it).
# ---------------------------------------------------------------------------
STORAGE = os.environ.get("SIFT_STORAGE", "sqlite").strip().lower()
DB_DSN = os.environ.get("SIFT_DB_DSN", "")

# ---------------------------------------------------------------------------
# Optional enrichment API keys. Leave unset and sift simply skips those
# signals — it still works, just with less to go on. Set them via real
# environment variables or a local .env file (KEY=value per line).
# ---------------------------------------------------------------------------

def _load_dotenv(path=".env"):
    """Minimal .env loader so we keep zero third-party dependencies."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

ABUSEIPDB_KEY = os.environ.get("ABUSEIPDB_KEY", "")
VIRUSTOTAL_KEY = os.environ.get("VIRUSTOTAL_KEY", "")

# ---------------------------------------------------------------------------
# Threat-intel IP feeds (free, no API key, no account).
#
# Each of these is a plain-text bulk IP blocklist, fetched over HTTPS and
# cached in the same enrich_cache table as AbuseIPDB/VirusTotal lookups,
# refreshed at most once every THREAT_FEED_REFRESH_HOURS. A source IP found
# on any of them contributes WEIGHTS["threat_feed_ip"] (Tor exit nodes are
# scored separately via WEIGHTS["tor_exit_node"] — see THREAT_FEEDS below).
#
# If a feed can't be reached, sift quietly falls back to the last copy it
# fetched (or skips the signal entirely if it's never fetched at all) —
# exactly like every other enrichment lookup, it never blocks ingestion.
#
# Set ENABLE_THREAT_FEEDS = False to turn all of these off, e.g. for a fully
# offline/air-gapped sift. LOCAL_BLOCKLIST_PATH below works with no network
# at all and is unaffected by this flag.
# ---------------------------------------------------------------------------
ENABLE_THREAT_FEEDS = True
THREAT_FEED_REFRESH_HOURS = 12

# How long to cache a successful keyed enrichment result before re-checking.
ENRICH_CACHE_IP_TTL_HOURS = 24
ENRICH_CACHE_HASH_TTL_HOURS = 168  # 7 days — file reputations change slowly
# How long to wait before retrying a failed (network/API) enrichment lookup.
ENRICH_NEGATIVE_CACHE_TTL_HOURS = 1

THREAT_FEEDS = {
    "feodotracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "sslbl": "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
    "tor_exit": "https://check.torproject.org/torbulkexitlist",
}

# Human-readable names for the receipt. "local_blocklist" isn't a real feed
# above — it's the label for a hit in LOCAL_BLOCKLIST_PATH.
THREAT_FEED_LABELS = {
    "feodotracker": "abuse.ch Feodo Tracker (botnet C2 IPs)",
    "sslbl": "abuse.ch SSLBL (malicious SSL certificate IPs)",
    "tor_exit": "the Tor exit-node directory",
    "local_blocklist": "your local blocklist",
}

# Optional local IP blocklist file: one IP per line, '#' comments allowed,
# blank lines ignored. For fully air-gapped use (no internet access at all)
# or to drop in IOCs from a feed sift doesn't fetch directly. A hit here adds
# WEIGHTS["threat_feed_ip"], same as a hit on any feed above.
LOCAL_BLOCKLIST_PATH = os.environ.get("SIFT_LOCAL_BLOCKLIST", "")

# ---------------------------------------------------------------------------
# Outbound notification (optional).
# Set this to a Slack/Mattermost/Discord incoming-webhook URL and sift will
# POST a short summary there whenever an alert is scored ESCALATE. Leave it
# unset and sift stays silent — nothing else changes.
# ---------------------------------------------------------------------------
ESCALATE_WEBHOOK_URL = os.environ.get("ESCALATE_WEBHOOK_URL", "")

# ---------------------------------------------------------------------------
# TheHive (optional).
# Set both and sift will create a TheHive alert — with the full receipt in
# the description — for every ESCALATE verdict, alongside (or instead of)
# the chat webhook above. THEHIVE_URL is your instance's base URL (e.g.
# https://thehive.example.org); THEHIVE_API_KEY needs permission to create
# alerts. Leave either unset and sift skips this — nothing else changes.
# ---------------------------------------------------------------------------
THEHIVE_URL = os.environ.get("THEHIVE_URL", "").rstrip("/")
THEHIVE_API_KEY = os.environ.get("THEHIVE_API_KEY", "")

# ---------------------------------------------------------------------------
# ServiceNow (optional).
# Set SERVICENOW_INSTANCE (e.g. https://dev12345.service-now.com) plus
# SERVICENOW_USER and SERVICENOW_PASSWORD to open an incident for every
# ESCALATE verdict. SERVICENOW_ASSIGNMENT_GROUP is optional.
# ---------------------------------------------------------------------------
SERVICENOW_INSTANCE = os.environ.get("SERVICENOW_INSTANCE", "").rstrip("/")
SERVICENOW_USER = os.environ.get("SERVICENOW_USER", "")
SERVICENOW_PASSWORD = os.environ.get("SERVICENOW_PASSWORD", "")
SERVICENOW_ASSIGNMENT_GROUP = os.environ.get("SERVICENOW_ASSIGNMENT_GROUP", "")

# ---------------------------------------------------------------------------
# Digest email (optional, off by default).
# A periodic roundup of new ESCALATE/REVIEW alerts, mailed to every active
# user with an email address set on /account — distinct from the per-event
# notifications above (chat/TheHive/ServiceNow fire once per ESCALATE; this
# is a batched summary on a timer, closer to "what happened since I last
# checked"). SIFT_DIGEST_ENABLED turns the background worker on; it's a
# no-op with no SMTP_HOST configured. sift never bundles a mail server.
# ---------------------------------------------------------------------------
DIGEST_ENABLED = os.environ.get("SIFT_DIGEST_ENABLED", "0") == "1"
DIGEST_INTERVAL_HOURS = float(os.environ.get("SIFT_DIGEST_INTERVAL_HOURS", "24"))
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "") or SMTP_USER
SMTP_USE_TLS = os.environ.get("SMTP_USE_TLS", "1") == "1"

# ---------------------------------------------------------------------------
# Webhook authentication (optional but strongly recommended).
# Set SIFT_WEBHOOK_TOKEN to any secret string. All /webhook/* POSTs must then
# include the header:  X-Sift-Webhook-Token: <your-token>
# Leave unset and all webhooks are accepted without a token (useful for local
# testing; restrict at the network layer instead).
# ---------------------------------------------------------------------------
SIFT_WEBHOOK_TOKEN = os.environ.get("SIFT_WEBHOOK_TOKEN", "")

# ---------------------------------------------------------------------------
# Session authentication (optional).
# Set SIFT_SESSION_SECRET to a fixed random hex string so sessions survive
# server restarts. Leave unset and a new secret is generated each boot
# (all existing sessions are invalidated on restart — acceptable for dev).
# SESSION_IDLE_HOURS signs a session out after that many hours without a
# request, independent of the absolute SESSION_MAX_HOURS cap; 0 disables.
# ---------------------------------------------------------------------------
SESSION_MAX_HOURS = int(os.environ.get("SIFT_SESSION_HOURS", "24"))
SESSION_IDLE_HOURS = int(os.environ.get("SIFT_SESSION_IDLE_HOURS", "4"))
SESSION_SECRET = os.environ.get("SIFT_SESSION_SECRET", _secrets.token_hex(32))

# ---------------------------------------------------------------------------
# Password hashing cost.
# New and re-hashed passwords use PBKDF2-HMAC-SHA256 at this many iterations
# (OWASP's 2024 recommendation is 600,000). Existing hashes made at an older
# cost are upgraded transparently on the user's next successful login.
# ---------------------------------------------------------------------------
PBKDF2_ITERATIONS = int(os.environ.get("SIFT_PBKDF2_ITERATIONS", "600000"))

# ---------------------------------------------------------------------------
# Per-account login lockout (persisted in the DB; complements the per-IP
# rate limiter below). After LOGIN_LOCKOUT_THRESHOLD consecutive failures an
# account is locked with exponential backoff — 60s doubling per further
# failure, capped at LOGIN_LOCKOUT_MAX_S. A successful login, an admin
# password reset, or `python cli.py reset-password` clears it.
# ---------------------------------------------------------------------------
LOGIN_LOCKOUT_THRESHOLD = int(os.environ.get("SIFT_LOCKOUT_THRESHOLD", "5"))
LOGIN_LOCKOUT_MAX_S = int(os.environ.get("SIFT_LOCKOUT_MAX_S", "900"))

# ---------------------------------------------------------------------------
# Audit log retention. Events older than this many days are purged at server
# startup; 0 keeps everything forever. (`reset-demo` also clears the log.)
# ---------------------------------------------------------------------------
AUDIT_RETENTION_DAYS = int(os.environ.get("SIFT_AUDIT_RETENTION_DAYS", "365"))

# ---------------------------------------------------------------------------
# Trusted-reverse-proxy header authentication (OFF by default).
#
# For SSO setups: an authenticating proxy (Authelia, oauth2-proxy, nginx
# basic-auth, ...) in front of sift sets a header naming the signed-in user,
# and sift trusts it — but ONLY when the direct client IP of the request is
# inside TRUSTED_PROXY_IPS (comma-separated CIDRs). That IP pin is the whole
# security model: without it, anyone who can reach the port can impersonate
# any user by setting the header themselves.
#
# Only enable when sift is reachable exclusively through the proxy, and make
# sure the proxy strips/overwrites the header on inbound requests. With
# PROXY_AUTO_CREATE=1, unknown header usernames are auto-provisioned as
# read_only accounts (promote them on /users afterwards if needed).
# ---------------------------------------------------------------------------
TRUSTED_PROXY_HEADER = os.environ.get("SIFT_TRUSTED_PROXY_HEADER", "")   # e.g. "X-Remote-User"
TRUSTED_PROXY_IPS = [c.strip() for c in os.environ.get("SIFT_TRUSTED_PROXY_IPS", "").split(",") if c.strip()]
PROXY_AUTO_CREATE = os.environ.get("SIFT_PROXY_AUTO_CREATE", "0") == "1"

# ---------------------------------------------------------------------------
# Role capabilities.
# Roles are named bundles of capabilities; route guards check capabilities,
# not role strings, so "an analyst who can't bulk-decide" is a data change
# (users.denied_caps), not a code change. Per-user overrides live on the
# users row: extra_caps (additive) and denied_caps (subtractive), JSON lists.
# ---------------------------------------------------------------------------
ROLE_CAPS = {
    "read_only": {"view"},
    "analyst":   {"view", "triage", "bulk", "snooze", "assign"},
    "admin":     {"view", "triage", "bulk", "snooze", "assign",
                  "manage_users", "view_audit"},
}

# ---------------------------------------------------------------------------
# Alert assignment.
# When AUTO_ASSIGN_ON_VERDICT is on, deciding an unassigned alert claims it
# retroactively so ownership and attribution agree. Ownership is always soft:
# anyone with the assign capability can take over, and every takeover is
# audited.
# ---------------------------------------------------------------------------
AUTO_ASSIGN_ON_VERDICT = os.environ.get("SIFT_AUTO_ASSIGN_ON_VERDICT", "1") == "1"

# ---------------------------------------------------------------------------
# Per-analyst trust in the learning loop.
# An analyst whose verdicts keep getting overturned by colleagues contributes
# less weight to a rule's false-positive tally (Wilson lower bound of their
# non-overturned rate, floored at ANALYST_TRUST_FLOOR). Weights never exceed
# 1.0 — trust dampens noise, it never amplifies a voice. Analysts with fewer
# than ANALYST_TRUST_MIN_DECISIONS decisions weigh a neutral 1.0: absence of
# track record is not evidence of unreliability.
# ---------------------------------------------------------------------------
ANALYST_TRUST_ENABLED = os.environ.get("SIFT_ANALYST_TRUST", "1") == "1"
ANALYST_TRUST_Z = float(os.environ.get("SIFT_ANALYST_TRUST_Z", "1.0"))
ANALYST_TRUST_FLOOR = float(os.environ.get("SIFT_ANALYST_TRUST_FLOOR", "0.25"))
ANALYST_TRUST_MIN_DECISIONS = int(os.environ.get("SIFT_ANALYST_TRUST_MIN_DECISIONS", "5"))

# ---------------------------------------------------------------------------
# Development no-auth mode.
# In production, sift requires at least one user account before it will serve
# authenticated routes. Set SIFT_DEV_NO_AUTH=1 only for demos where you want
# the "no users yet = admin bypass" convenience without creating an account.
# Never set this in production.
# ---------------------------------------------------------------------------
SIFT_DEV_NO_AUTH = os.environ.get("SIFT_DEV_NO_AUTH", "0") == "1"

# ---------------------------------------------------------------------------
# Secure cookie flag.
# When enabled (the default), the session cookie is sent with the Secure
# attribute so browsers only transmit it over HTTPS. Disable only for local
# HTTP testing (SIFT_COOKIE_SECURE=0).
# ---------------------------------------------------------------------------
SIFT_COOKIE_SECURE = os.environ.get("SIFT_COOKIE_SECURE", "1") == "1"

# ---------------------------------------------------------------------------
# Raw-JSON redaction and retention.
# When SIFT_REDACT_RAW=1, sensitive keys are stripped from the stored raw_json
# before the alert is written to the DB (normalized fields and the receipt are
# always kept). SIFT_RAW_RETENTION_DAYS sets how many days raw_json is kept
# before it is replaced with a redacted placeholder; 0 disables expiry.
# ---------------------------------------------------------------------------
SIFT_REDACT_RAW = os.environ.get("SIFT_REDACT_RAW", "0") == "1"
SIFT_RAW_RETENTION_DAYS = int(os.environ.get("SIFT_RAW_RETENTION_DAYS", "30"))

# Keys whose values are redacted when SIFT_REDACT_RAW=1.
RAW_REDACT_KEYS = {
    "authorization", "cookie", "session", "password", "token",
    "secret", "api_key", "access_key", "apikey", "passwd",
    "credential", "credentials", "private_key",
}

# ---------------------------------------------------------------------------
# Rate limiting (in-memory, resets on restart).
# Login: at most RATE_LIMIT_LOGIN_MAX failures per RATE_LIMIT_LOGIN_WINDOW_S
# seconds per source IP before returning 429.
# Webhook: at most RATE_LIMIT_WEBHOOK_MAX requests per
# RATE_LIMIT_WEBHOOK_WINDOW_S seconds per source IP.
# ---------------------------------------------------------------------------
RATE_LIMIT_LOGIN_MAX = int(os.environ.get("SIFT_LOGIN_RATE_MAX", "5"))
RATE_LIMIT_LOGIN_WINDOW_S = int(os.environ.get("SIFT_LOGIN_RATE_WINDOW", "300"))
RATE_LIMIT_WEBHOOK_MAX = int(os.environ.get("SIFT_WEBHOOK_RATE_MAX", "120"))
RATE_LIMIT_WEBHOOK_WINDOW_S = int(os.environ.get("SIFT_WEBHOOK_RATE_WINDOW", "60"))
