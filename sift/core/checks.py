"""
The scoring checks — the heart of sift.

Each check looks at one aspect of an alert and either stays silent (returns
None) or returns a single receipt line: a human-readable label, a point value
(+ raises suspicion, - lowers it), and a short detail explaining itself.

The whole design rule here is: every point that moves the score must come with
a sentence a tired analyst can read at 3am and immediately agree or disagree
with. No hidden math. Adding a new signal = adding one function to this file
and listing it in ALL_CHECKS at the bottom.
"""

import collections
import datetime as dt
import ipaddress
import math

import config


def _line(label, points, detail):
    return {"label": label, "points": int(points), "detail": detail}


def _ip_in_list(ip, entries):
    try:
        addr = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    for entry in entries:
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


def _shannon_entropy(s):
    """Bits of entropy per character. Random-looking, high-entropy strings
    (the payload chunks DNS-tunneling tools stuff into subdomain labels) score
    high; ordinary words and hostnames score low."""
    if not s:
        return 0.0
    counts = collections.Counter(s)
    length = len(s)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def _wilson_lower_bound(successes, total, z):
    """
    Lower bound of the Wilson score confidence interval for a proportion.

    With few observations this sits well below the raw rate (so a rule with
    one false positive isn't treated as "100% noisy"); as observations pile
    up it converges on the raw rate. That single curve replaces a hard
    minimum-observations cutoff.
    """
    if total <= 0:
        return 0.0
    p = successes / total
    z2 = z * z
    denom = 1 + z2 / total
    center = p + z2 / (2 * total)
    margin = z * ((p * (1 - p) / total + z2 / (4 * total * total)) ** 0.5)
    return (center - margin) / denom


# --- checks ---------------------------------------------------------------
# Signature: check(alert: dict, ctx: dict) -> line dict | None
# ctx holds anything that needed a database or network lookup, gathered once
# by the scorer so individual checks stay cheap and pure.


def check_severity(alert, ctx):
    level = alert.get("rule_level") or 0
    if level <= 0:
        return None
    points = level * config.WEIGHTS["severity_multiplier"]
    detail = alert.get("severity_detail") or f"Severity level {level} of 15"
    return _line("SIEM severity", points, detail)


def check_bad_ip(alert, ctx):
    intel = ctx.get("ip_intel")
    if not intel:
        return None
    score = intel.get("abuse_score", 0)
    if score < 25:
        return None
    # Full weight for a confident hit, half for a borderline one.
    weight = config.WEIGHTS["bad_ip"]
    points = weight if score >= 50 else weight // 2
    return _line(
        "Malicious source IP",
        points,
        f"{alert.get('src_ip')} — AbuseIPDB confidence {score}% "
        f"({intel.get('reports', 0)} reports)",
    )


def check_threat_feed_ip(alert, ctx):
    hits = ctx.get("ip_feed_hit")
    if not hits:
        return None
    feeds = [f for f in hits.get("feeds", []) if f != "tor_exit"]
    if not feeds:
        return None
    names = ", ".join(config.THREAT_FEED_LABELS.get(f, f) for f in feeds)
    return _line(
        "Known-malicious source IP",
        config.WEIGHTS["threat_feed_ip"],
        f"{alert.get('src_ip')} appears on {names}",
    )


def check_tor_exit(alert, ctx):
    hits = ctx.get("ip_feed_hit")
    if not hits or "tor_exit" not in hits.get("feeds", []):
        return None
    return _line(
        "Source is a Tor exit node",
        config.WEIGHTS["tor_exit_node"],
        f"{alert.get('src_ip')} is listed in {config.THREAT_FEED_LABELS['tor_exit']}",
    )


def check_bad_hash(alert, ctx):
    intel = ctx.get("hash_intel")
    if not intel:
        return None
    malicious = intel.get("malicious", 0)
    if malicious < 1:
        return None
    return _line(
        "Malicious file hash",
        config.WEIGHTS["bad_hash"],
        f"Flagged by {malicious}/{intel.get('total', '?')} VirusTotal engines",
    )


def check_critical_asset(alert, ctx):
    target = (alert.get("target") or "").lower()
    if not target:
        return None
    for asset in config.CRITICAL_ASSETS:
        if asset.lower() in target:
            return _line(
                "Critical asset",
                config.WEIGHTS["critical_asset"],
                f"Target '{alert.get('target')}' matches critical asset '{asset}'",
            )
    return None


def check_off_hours(alert, ctx):
    hour = ctx.get("hour")
    if hour is None:
        return None
    if config.BUSINESS_START <= hour < config.BUSINESS_END:
        return None
    return _line(
        "Outside business hours",
        config.WEIGHTS["off_hours"],
        f"Activity at {hour:02d}:00, outside "
        f"{config.BUSINESS_START:02d}:00-{config.BUSINESS_END:02d}:00",
    )


def check_new_source_for_user(alert, ctx):
    user = alert.get("src_user")
    ip = alert.get("src_ip")
    if not user or not ip:
        return None
    history = ctx.get("user_history") or {}
    if history.get("total", 0) < config.MIN_OBSERVATIONS_FOR_USER_HISTORY:
        return None
    if history.get("seen_this_ip"):
        return None
    return _line(
        "Unfamiliar source for user",
        config.WEIGHTS["new_source_for_user"],
        f"'{user}' has never alerted from {ip} before "
        f"(seen from other sources in {history['total']} prior alerts)",
    )


def _min_distinct_ip_gap_minutes(events, current_ip):
    """Minimum time gap, in minutes, between two consecutive alerts (oldest
    first, including the not-yet-persisted current one) that came from
    different source IPs. None if there's nothing to compare against."""
    if not events:
        return None
    timeline = []
    for src_ip, received_at in events:
        try:
            timeline.append((src_ip, dt.datetime.fromisoformat(received_at)))
        except (TypeError, ValueError):
            continue
    timeline.append((current_ip, dt.datetime.now()))
    timeline.sort(key=lambda pair: pair[1])
    gaps = [
        (timeline[i + 1][1] - timeline[i][1]).total_seconds() / 60
        for i in range(len(timeline) - 1)
        if timeline[i][0] != timeline[i + 1][0]
    ]
    return min(gaps) if gaps else None


def check_velocity(alert, ctx):
    user = alert.get("src_user")
    ip = alert.get("src_ip")
    if not user or not ip:
        return None
    ips = (ctx.get("recent_ips") or set()) | {ip}
    if len(ips) < config.VELOCITY_IP_THRESHOLD:
        return None

    points = config.WEIGHTS["velocity"]
    rapid_detail = ""
    gap = _min_distinct_ip_gap_minutes(ctx.get("recent_ip_events") or [], ip)
    if gap is not None and gap < config.VELOCITY_MIN_GAP_MINUTES:
        points += config.WEIGHTS["velocity_rapid_switch_bonus"]
        rapid_detail = (
            f" — and switched source IPs within {gap:.1f} minutes, faster "
            f"than real-world travel would allow"
        )

    return _line(
        "Source-IP velocity",
        points,
        f"'{user}' alerted from {len(ips)} different source IPs "
        f"({', '.join(sorted(ips))}) within {config.VELOCITY_WINDOW_HOURS}h — "
        f"possible impossible travel or a shared/stolen credential{rapid_detail}",
    )


def check_allowlisted_ip(alert, ctx):
    ip = alert.get("src_ip")
    if ip and _ip_in_list(ip, config.ALLOWLIST_IPS):
        return _line(
            "Trusted source",
            config.WEIGHTS["allowlisted_ip"],
            f"{ip} is on the allowlist",
        )
    return None


def check_allowlisted_user(alert, ctx):
    user = alert.get("src_user")
    if not user:
        return None
    allowed = {u.lower() for u in config.ALLOWLIST_USERS}
    if user.lower() in allowed:
        return _line(
            "Trusted user",
            config.WEIGHTS["allowlisted_user"],
            f"'{user}' is on the user allowlist",
        )
    return None


def check_allowlisted_hash(alert, ctx):
    file_hash = alert.get("file_hash")
    if not file_hash:
        return None
    allowed = {h.lower() for h in config.ALLOWLIST_HASHES}
    if file_hash.lower() in allowed:
        return _line(
            "Trusted file hash",
            config.WEIGHTS["allowlisted_hash"],
            f"{file_hash} is on the hash allowlist",
        )
    return None


def check_noisy_rule(alert, ctx):
    per_asset = ctx.get("rule_target_stats")
    scope = ""
    if per_asset and per_asset.get("total", 0) >= config.NOISY_RULE_MIN_PER_ASSET:
        stats = per_asset
        scope = f" on '{alert.get('target')}'"
    else:
        stats = ctx.get("rule_stats")
    if not stats:
        return None
    total = stats.get("total", 0)
    fp = stats.get("fp", 0)
    if total == 0 or fp == 0:
        return None
    confidence = _wilson_lower_bound(fp, total, config.NOISY_RULE_CONFIDENCE_Z)
    points = round(config.WEIGHTS["noisy_rule_max_penalty"] * confidence)
    if points == 0:
        return None
    fp_rate = fp / total
    return _line(
        "Historically noisy rule",
        points,
        f"False alarm {fp}/{total} times ({fp_rate:.0%}){scope} — "
        f"{confidence:.0%} confident it's at least that noisy",
    )


def check_rule_drift(alert, ctx):
    activity = ctx.get("rule_activity")
    if not activity or activity["total"] < config.DRIFT_MIN_LIFETIME_ALERTS:
        return None
    try:
        first_seen = dt.datetime.fromisoformat(activity["first_seen"])
    except (TypeError, ValueError):
        return None
    age_hours = (dt.datetime.now() - first_seen).total_seconds() / 3600
    if age_hours <= 0:
        return None
    baseline = activity["total"] * config.DRIFT_WINDOW_HOURS / age_hours
    recent = activity["recent"]
    if baseline <= 0 or recent < config.DRIFT_SPIKE_MULTIPLIER * baseline:
        return None
    return _line(
        "Rule activity spike",
        config.WEIGHTS["rule_drift"],
        f"Rule {alert.get('rule_id')} has fired {recent}x in the last "
        f"{config.DRIFT_WINDOW_HOURS}h, vs. a historical average of "
        f"~{baseline:.1f}x/{config.DRIFT_WINDOW_HOURS}h",
    )


def check_duplicate_flood(alert, ctx):
    count = ctx.get("duplicate_count", 0)
    if count < config.DUPLICATE_FLOOD_COUNT:
        return None
    return _line(
        "Repeated noise",
        config.WEIGHTS["duplicate_flood"],
        f"{count} identical alerts in the last {config.DUPLICATE_WINDOW_HOURS}h "
        f"(same rule + source)",
    )


def check_lolbin(alert, ctx):
    text = (alert.get("command_line") or alert.get("rule_desc") or "").lower()
    if not text:
        return None
    binary_hit = next((b for b in config.LOLBIN_BINARIES if b in text), None)
    if not binary_hit:
        return None
    arg_hit = next((a for a in config.LOLBIN_SUSPICIOUS_ARGS if a in text), None)
    if not arg_hit:
        return None
    return _line(
        "LOLBin usage",
        config.WEIGHTS["lolbin"],
        f"Command line invokes '{binary_hit}' with suspicious argument "
        f"'{arg_hit}' — a living-off-the-land binary commonly abused to "
        f"evade detection",
    )


def check_dns_tunneling(alert, ctx):
    """
    DNS-tunneling tools (iodine, dnscat2, and friends) stuff base32/base64/
    hex-encoded payload data into the leftmost DNS label. Char-level Shannon
    entropy alone can't tell that apart from an ordinary long, multi-word
    hostname — "static-assets-cdn-us-east-1-prod" scores nearly as high as
    genuine encoded data, since a hyphenated word list still spreads across
    many distinct characters. Real encoding alphabets (hex, base32, base64)
    never use hyphens or underscores, so requiring a hyphen/underscore-free
    label is a cheap, strong filter that separates the two.

    Known limitation: auto-generated hex/base32 identifiers used legitimately
    as hostnames (e.g. some cloud-provider CDN distribution names, container
    IDs) can still look identical to tunneling payloads. No stdlib-only,
    zero-history heuristic can fully rule that out.
    """
    query = alert.get("dns_query")
    if not query:
        return None
    query = str(query)
    if len(query) < config.DNS_QUERY_MIN_LEN:
        return None
    label = query.split(".")[0]
    if any(c in label for c in "-_"):
        return None
    entropy = _shannon_entropy(label)
    if entropy < config.DNS_ENTROPY_THRESHOLD:
        return None
    label_count = query.count(".") + 1
    return _line(
        "Possible DNS tunneling",
        config.WEIGHTS["dns_tunneling"],
        f"Query '{query}' has a high-entropy leftmost label "
        f"({entropy:.1f} bits/char over {len(label)} chars, {label_count} "
        f"labels, {len(query)} chars total) — a common DNS-tunneling pattern",
    )


def check_process_lineage(alert, ctx):
    parent = (alert.get("parent_process") or "").lower()
    child = (alert.get("image") or "").lower()
    if not parent or not child:
        return None

    for parent_sub, child_sub in config.SUSPICIOUS_LINEAGE:
        if parent_sub in parent and child_sub in child:
            return _line(
                "Suspicious process lineage",
                config.WEIGHTS["process_lineage"],
                f"'{child}' was spawned by '{parent}' — a known "
                f"malicious-macro/social-engineering pattern",
            )

    if any(p in parent for p in config.OFFICE_OR_BROWSER_PARENTS):
        lolbin_hit = next((b for b in config.LOLBIN_BINARIES if b in child), None)
        if lolbin_hit:
            return _line(
                "Suspicious process lineage",
                config.WEIGHTS["process_lineage"],
                f"'{lolbin_hit}' was spawned by office/browser process "
                f"'{parent}' — office and browser apps don't normally "
                f"launch scripting/LOLBin tools",
            )
    return None


# Order here is the order line items appear on the receipt.
ALL_CHECKS = [
    check_severity,
    check_critical_asset,
    check_bad_ip,
    check_threat_feed_ip,
    check_tor_exit,
    check_bad_hash,
    check_off_hours,
    check_new_source_for_user,
    check_velocity,
    check_noisy_rule,
    check_rule_drift,
    check_duplicate_flood,
    check_lolbin,
    check_dns_tunneling,
    check_process_lineage,
    check_allowlisted_ip,
    check_allowlisted_user,
    check_allowlisted_hash,
]
