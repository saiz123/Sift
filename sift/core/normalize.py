"""
Turn a raw alert from any supported source into the small, flat shape the
scorer understands.

Source alerts are deeply nested and vary by rule type, so we reach into the
likely places for each field and fall back gracefully when something's
missing. Adding a new source means adding a sibling normaliser here and
wiring it to a route in sift.py; nothing downstream needs to know which tool
an alert came from.

Every normaliser returns either ``None`` (skip this payload — e.g. a
Suricata "flow" event that isn't an alert) or a dict with these keys:

    source          short name of the source, e.g. "wazuh"
    rule_id         the source's rule/signature/finding identifier
    rule_desc       a human description of what fired
    rule_level      severity normalised onto sift's 0-15 scale
    severity_detail a sentence explaining how rule_level was derived
    src_ip          the source/attacker IP, if any
    src_user        the user involved, if any
    target          the asset the alert concerns (host, instance, etc.)
    file_hash       a file hash involved, if any
    timestamp       the source's own timestamp for the event
    raw             the untouched original payload

A normaliser may also set optional extra keys read by specific scoring
signals when its source carries the data — e.g. normalize_sysmon sets image,
command_line, parent_process, and dns_query for the LOLBin, process-lineage,
and DNS-tunneling checks. These aren't dedicated DB columns; they're
recoverable via raw_json like everything else.
"""

import json

import config


def _dig(d, *path, default=None):
    """Safely walk a chain of dict keys."""
    cur = d
    for key in path:
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return default
    return cur


def _dig_path(d, path, default=None):
    """Like _dig, but the path is a single dotted string, e.g. "alert.severity"."""
    if not path:
        return default
    return _dig(d, *str(path).split("."), default=default)


def _first(*values):
    for v in values:
        if v not in (None, "", []):
            return v
    return None


def _first_of(items):
    """The first dict in a list field (e.g. hostStates[0]), or {} if empty/missing."""
    if isinstance(items, list) and items and isinstance(items[0], dict):
        return items[0]
    return {}


def _to_str(v):
    """Coerce a scalar to str, or return None for dict/list — prevents SQLite bind errors."""
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return None
    return str(v)


def _clamp_level(value):
    """Round to the nearest int and clamp onto sift's 0-15 severity scale."""
    try:
        level = round(float(value))
    except (TypeError, ValueError):
        return 0
    return max(0, min(15, level))


def _scale_to_15(value, max_value):
    """Map a 0..max_value severity onto sift's 0-15 scale."""
    try:
        value = float(value)
        max_value = float(max_value)
    except (TypeError, ValueError):
        return 0
    if max_value <= 0:
        return 0
    return _clamp_level(value / max_value * 15)


def normalize_wazuh(raw):
    if not isinstance(raw, dict):
        return None
    rule = raw.get("rule", {}) if isinstance(raw, dict) else {}
    data = raw.get("data", {}) if isinstance(raw, dict) else {}
    agent = raw.get("agent", {}) if isinstance(raw, dict) else {}
    syscheck = raw.get("syscheck", {}) if isinstance(raw, dict) else {}

    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0

    src_ip = _first(
        data.get("srcip"),
        _dig(data, "src_ip"),
        _dig(raw, "src_ip"),
    )

    file_hash = _first(
        data.get("sha256"),
        data.get("md5"),
        syscheck.get("sha256_after"),
        syscheck.get("md5_after"),
        _dig(data, "hash"),
    )

    # The asset the alert fired on is the most useful "target" for judging
    # blast radius, so we prefer the agent name and fall back to the location.
    target = _first(
        agent.get("name"),
        raw.get("location"),
        agent.get("ip"),
    )

    return {
        "source": "wazuh",
        "rule_id": _to_str(rule.get("id")),
        "rule_desc": _to_str(rule.get("description")),
        "rule_level": level,
        "severity_detail": f"Wazuh rule level {level} of 15",
        "src_ip": _to_str(src_ip),
        "src_user": _to_str(_first(data.get("srcuser"), data.get("dstuser"), data.get("user"))),
        "target": _to_str(target),
        "file_hash": _to_str(file_hash),
        "timestamp": raw.get("timestamp"),
        "raw": raw,
    }


def normalize_suricata(raw):
    """
    Turn a Suricata EVE JSON "alert" event into sift's flat shape.

    eve.json carries many event types (flow, dns, http, tls, ...); only
    "alert" events represent a signature firing, so anything else is skipped
    by returning None — point sift at the whole eve.json without flooding
    the queue with non-alert traffic records.
    """
    if not isinstance(raw, dict):
        return None
    alert = raw.get("alert")
    if raw.get("event_type") != "alert" or not isinstance(alert, dict):
        return None

    fileinfo = raw.get("fileinfo") if isinstance(raw.get("fileinfo"), dict) else {}

    try:
        severity = int(alert.get("severity", 3))
    except (TypeError, ValueError):
        severity = 3

    # Suricata severity runs 1 (highest priority) to 3 (lowest) — the
    # opposite direction from sift's scale, so flip it before spreading it
    # across 0-15.
    level = _clamp_level((4 - severity) * 5)

    sig_id = alert.get("signature_id")

    return {
        "source": "suricata",
        "rule_id": _to_str(sig_id),
        "rule_desc": _to_str(_first(alert.get("signature"), alert.get("category"))),
        "rule_level": level,
        "severity_detail": f"Suricata severity {severity} (1=highest, 3=lowest) -> level {level} of 15",
        "src_ip": _to_str(raw.get("src_ip")),
        "src_user": None,
        "target": _to_str(_first(raw.get("dest_ip"), raw.get("host"))),
        "file_hash": _to_str(_first(fileinfo.get("sha256"), fileinfo.get("md5"))),
        "timestamp": raw.get("timestamp"),
        "raw": raw,
    }


# ECS's free-text rule.severity (low/medium/high/critical) spread evenly
# across sift's 0-15 scale.
_ECS_SEVERITY_LEVELS = {"low": 4, "medium": 8, "high": 12, "critical": 15}


def normalize_elastic(raw):
    """
    Turn an Elastic Common Schema (ECS) document — e.g. a Kibana detection
    alert sent via a webhook connector, or any ECS-shaped JSON from Beats/
    Elastic Agent/Logstash — into sift's flat shape.
    """
    if not isinstance(raw, dict):
        return None

    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    event = raw.get("event") if isinstance(raw.get("event"), dict) else {}
    source = raw.get("source") if isinstance(raw.get("source"), dict) else {}
    destination = raw.get("destination") if isinstance(raw.get("destination"), dict) else {}
    host = raw.get("host") if isinstance(raw.get("host"), dict) else {}
    user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    file_ = raw.get("file") if isinstance(raw.get("file"), dict) else {}
    file_hash = file_.get("hash") if isinstance(file_.get("hash"), dict) else {}

    label = (rule.get("severity") or "").lower()
    risk_score = _first(rule.get("risk_score"), event.get("risk_score"))

    if label in _ECS_SEVERITY_LEVELS:
        level = _ECS_SEVERITY_LEVELS[label]
        severity_detail = f"Elastic rule severity '{label}' -> level {level} of 15"
    elif risk_score is not None:
        level = _scale_to_15(risk_score, 100)
        severity_detail = f"Elastic risk score {risk_score}/100 -> level {level} of 15"
    elif event.get("severity") is not None:
        raw_severity = event.get("severity")
        level = _scale_to_15(raw_severity, 100)
        severity_detail = f"Elastic event severity {raw_severity} -> level {level} of 15"
    else:
        level = 0
        severity_detail = "Elastic alert carried no severity field"

    rule_id = _first(rule.get("id"), rule.get("uuid"))

    return {
        "source": "elastic",
        "rule_id": _to_str(rule_id),
        "rule_desc": _to_str(_first(rule.get("description"), rule.get("name"))),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(source.get("ip")),
        "src_user": _to_str(user.get("name")),
        "target": _to_str(_first(host.get("name"), destination.get("ip"))),
        "file_hash": _to_str(_first(file_hash.get("sha256"), file_hash.get("md5"), file_hash.get("sha1"))),
        "timestamp": raw.get("@timestamp"),
        "raw": raw,
    }


def _guardduty_remote_ip(raw):
    """GuardDuty buries the attacker IP under whichever action type fired."""
    action = _dig(raw, "service", "action", default={})
    if not isinstance(action, dict):
        return None
    for action_key in (
        "networkConnectionAction",
        "awsApiCallAction",
        "portProbeAction",
        "kubernetesApiCallAction",
    ):
        details = action.get(action_key)
        if not isinstance(details, dict):
            continue
        remote = details.get("remoteIpDetails")
        if isinstance(remote, dict) and remote.get("ipAddressV4"):
            return remote["ipAddressV4"]
        for probe in details.get("portProbeDetails") or []:
            remote = _dig(probe, "remoteIpDetails", default={})
            if isinstance(remote, dict) and remote.get("ipAddressV4"):
                return remote["ipAddressV4"]
    return None


def normalize_guardduty(raw):
    """Turn an AWS GuardDuty finding into sift's flat shape."""
    if not isinstance(raw, dict):
        return None
    if "type" not in raw or "severity" not in raw:
        return None

    try:
        severity = float(raw.get("severity", 0))
    except (TypeError, ValueError):
        severity = 0.0

    # GuardDuty severity runs 0.1 (informational) to 8.9 (critical).
    level = _scale_to_15(severity, 8.9)

    instance_id = _dig(raw, "resource", "instanceDetails", "instanceId")
    access_key_user = _dig(raw, "resource", "accessKeyDetails", "userName")

    return {
        "source": "guardduty",
        "rule_id": _to_str(raw.get("type")),
        "rule_desc": _to_str(_first(raw.get("title"), raw.get("description"))),
        "rule_level": level,
        "severity_detail": f"GuardDuty severity {severity:g} of 8.9 -> level {level} of 15",
        "src_ip": _to_str(_guardduty_remote_ip(raw)),
        "src_user": _to_str(access_key_user),
        "target": _to_str(_first(instance_id, raw.get("accountId"))),
        "file_hash": None,
        "timestamp": _first(raw.get("updatedAt"), raw.get("createdAt")),
        "raw": raw,
    }


# Microsoft Graph's free-text alert severity (informational/low/medium/high)
# spread across sift's 0-15 scale. The legacy alerts API has no "critical"
# tier, so "high" lands below the very top of the range.
_M365_SEVERITY_LEVELS = {"informational": 2, "low": 5, "medium": 9, "high": 13}


def normalize_m365(raw):
    """
    Turn a Microsoft Graph Security API alert (the `/security/alerts` shape —
    e.g. forwarded from Defender for Endpoint, Defender for Identity, Defender
    for Cloud Apps, or Sentinel) into sift's flat shape.
    """
    if not isinstance(raw, dict):
        return None
    if "vendorInformation" not in raw and "azureTenantId" not in raw:
        return None

    label = str(raw.get("severity") or "").lower()
    if label in _M365_SEVERITY_LEVELS:
        level = _M365_SEVERITY_LEVELS[label]
        severity_detail = f"Microsoft Graph severity '{label}' -> level {level} of 15"
    else:
        level = 0
        severity_detail = "Microsoft Graph alert carried no recognised severity"

    host = _first_of(raw.get("hostStates"))
    user = _first_of(raw.get("userStates"))
    network = _first_of(raw.get("networkConnections"))
    file_state = _first_of(raw.get("fileStates"))
    file_hash = file_state.get("fileHash") if isinstance(file_state.get("fileHash"), dict) else {}

    src_ip = _first(
        network.get("sourceAddress"),
        user.get("logonIp"),
        host.get("publicIpAddress"),
        host.get("privateIpAddress"),
    )

    category = raw.get("category")

    return {
        "source": "m365",
        "rule_id": _to_str(category),
        "rule_desc": _to_str(_first(raw.get("title"), raw.get("description"))),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(src_ip),
        "src_user": _to_str(_first(user.get("userPrincipalName"), user.get("accountName"))),
        "target": _to_str(_first(host.get("fqdn"), host.get("netBiosName"))),
        "file_hash": _to_str(file_hash.get("hashValue")),
        "timestamp": _first(raw.get("eventDateTime"), raw.get("createdDateTime")),
        "raw": raw,
    }


def normalize_generic(raw):
    """
    Turn arbitrary JSON into sift's flat shape using config.GENERIC_FIELD_MAP
    — a dict of dotted paths into `raw`, one per sift field, configured by
    the user for whatever tool they're wiring up. No Python required.
    """
    if not isinstance(raw, dict):
        return None

    field_map = config.GENERIC_FIELD_MAP

    def get(field):
        return _dig_path(raw, field_map.get(field))

    severity_raw = get("severity")
    severity_max = field_map.get("severity_max", 15)
    if severity_raw is not None:
        level = _scale_to_15(severity_raw, severity_max)
        severity_detail = f"severity {severity_raw}/{severity_max} -> level {level} of 15"
    else:
        level = 0
        severity_detail = "no severity field configured in GENERIC_FIELD_MAP"

    rule_id = get("rule_id")

    return {
        "source": "generic",
        "rule_id": _to_str(rule_id),
        "rule_desc": _to_str(get("rule_desc")),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(get("src_ip")),
        "src_user": _to_str(get("src_user")),
        "target": _to_str(get("target")),
        "file_hash": _to_str(get("file_hash")),
        "timestamp": get("timestamp"),
        "raw": raw,
    }


# CrowdStrike Falcon severity names → sift 0-15 scale.
_CS_SEVERITY_LEVELS = {
    "critical": 15,
    "high": 12,
    "medium": 8,
    "low": 4,
    "informational": 1,
}


def normalize_crowdstrike(raw):
    """
    Turn a CrowdStrike Falcon DetectionSummaryEvent (from the Falcon Streaming
    API or a SIEM connector) into sift's flat shape.

    Only DetectionSummaryEvent payloads are processed; anything else returns
    None so sift can be pointed at a raw event stream without flooding the
    queue with non-detection events.
    """
    if not isinstance(raw, dict):
        return None
    event = raw.get("event") if isinstance(raw.get("event"), dict) else raw
    if event.get("EventType") != "DetectionSummaryEvent":
        return None

    severity_name = str(event.get("SeverityName") or "").lower()
    level = _CS_SEVERITY_LEVELS.get(severity_name, 0)
    severity_detail = (
        f"CrowdStrike severity '{severity_name}' -> level {level} of 15"
        if severity_name else "CrowdStrike alert carried no severity"
    )

    technique = event.get("Technique") or event.get("Tactic") or ""
    desc = _first(
        event.get("DetectDescription"),
        f"{technique}: {event.get('FileName') or ''}" if technique else None,
        event.get("CommandLine"),
    )

    # Timestamp: CrowdStrike uses Unix epoch seconds in ProcessStartTime
    ts = None
    if event.get("ProcessStartTime"):
        try:
            import datetime as _dt
            ts = _dt.datetime.utcfromtimestamp(float(event["ProcessStartTime"])).isoformat() + "Z"
        except Exception:
            pass

    return {
        "source": "crowdstrike",
        "rule_id": _to_str(event.get("DetectId") or event.get("Scenario")),
        "rule_desc": _to_str(desc),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(_first(event.get("RemoteAddress"), event.get("LocalAddress"))),
        "src_user": _to_str(event.get("UserName")),
        "target": _to_str(event.get("ComputerName")),
        "file_hash": _to_str(_first(event.get("SHA256String"), event.get("MD5String"))),
        "timestamp": ts or raw.get("timestamp"),
        "raw": raw,
    }


# osquery severity keywords in query names → rough sift level.
_OSQUERY_SEVERITY_KEYWORDS = {
    "exec": 10, "process": 10, "shell": 10, "socket": 8, "network": 8,
    "user": 7, "login": 7, "auth": 7, "file": 6, "cron": 6,
    "kernel": 9, "rootkit": 12, "hidden": 11,
}


def normalize_osquery(raw):
    """
    Turn an osquery differential result — as forwarded by Fleet, osquery
    logger, or a webhook relay — into sift's flat shape.

    osquery emits results for every scheduled query; only rows with
    action="added" (new activity) are typically worth triaging — "removed"
    rows are retained in case the caller wants them but won't auto-escalate.
    Returns None if the payload doesn't look like an osquery result.
    """
    if not isinstance(raw, dict):
        return None
    if "name" not in raw or "columns" not in raw:
        return None

    cols = raw.get("columns") if isinstance(raw.get("columns"), dict) else {}
    name = str(raw.get("name") or "")
    action = str(raw.get("action") or "added")

    # Derive severity from query name keywords.
    level = 0
    name_lower = name.lower()
    for kw, pts in _OSQUERY_SEVERITY_KEYWORDS.items():
        if kw in name_lower:
            level = max(level, pts)
    level = min(level, 15)
    severity_detail = f"osquery query '{name}' (action={action}) -> level {level} of 15"

    # Timestamp: osquery uses Unix epoch in unixTime.
    ts = None
    if raw.get("unixTime"):
        try:
            import datetime as _dt
            ts = _dt.datetime.utcfromtimestamp(float(raw["unixTime"])).isoformat() + "Z"
        except Exception:
            pass

    src_ip = _to_str(_first(
        cols.get("remote_address"),
        cols.get("remote_ip"),
        cols.get("address"),
    ))

    return {
        "source": "osquery",
        "rule_id": _to_str(name),
        "rule_desc": _to_str(f"{action}: {name}"),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": src_ip,
        "src_user": _to_str(_first(cols.get("username"), cols.get("user"))),
        "target": _to_str(_first(raw.get("hostIdentifier"), raw.get("hostname"))),
        "file_hash": _to_str(_first(cols.get("sha256"), cols.get("md5"))),
        "timestamp": ts,
        "raw": raw,
    }


# OCSF severity_id values, for the receipt's explanation line.
_OCSF_SEVERITY_NAMES = {
    0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium",
    4: "High", 5: "Critical", 6: "Fatal",
}


def normalize_ocsf(raw):
    """
    Turn an OCSF (Open Cybersecurity Schema Framework) event — typically a
    Detection Finding (class_uid 2004) from any OCSF-speaking producer — into
    sift's flat shape.

    OCSF severity_id runs 0 (unknown) to 6 (fatal) and is scaled onto sift's
    0-15 range. Returns None if the payload doesn't carry the OCSF markers
    (class_uid + severity_id).
    """
    if not isinstance(raw, dict):
        return None
    if "class_uid" not in raw or "severity_id" not in raw:
        return None

    try:
        severity_id = int(raw.get("severity_id") or 0)
    except (TypeError, ValueError):
        severity_id = 0
    level = _scale_to_15(severity_id, 6)
    sev_name = _to_str(raw.get("severity")) or _OCSF_SEVERITY_NAMES.get(severity_id, "Unknown")
    severity_detail = f"OCSF severity {severity_id} of 6 ({sev_name}) -> level {level} of 15"

    finding = raw.get("finding_info") if isinstance(raw.get("finding_info"), dict) else {}
    evidence = _first_of(raw.get("evidences"))

    rule_id = _first(
        _dig(finding, "analytic", "uid"),
        _dig(finding, "analytic", "name"),
        _dig(raw, "metadata", "event_code"),
        finding.get("uid"),
        raw.get("class_uid"),
    )

    rule_desc = _first(
        finding.get("title"),
        raw.get("message"),
        raw.get("class_name"),
    )

    src_ip = _first(
        _dig(raw, "src_endpoint", "ip"),
        _dig(evidence, "src_endpoint", "ip"),
    )

    src_user = _first(
        _dig(raw, "actor", "user", "name"),
        _dig(raw, "user", "name"),
        _dig(evidence, "actor", "user", "name"),
    )

    target = _first(
        _dig(raw, "device", "hostname"),
        _dig(raw, "device", "name"),
        _dig(raw, "dst_endpoint", "hostname"),
        _dig(evidence, "device", "hostname"),
    )

    hashes = _first(
        _dig(raw, "file", "hashes"),
        _dig(evidence, "file", "hashes"),
    )
    file_hash = _dig(_first_of(hashes), "value")

    # OCSF time is Unix epoch milliseconds; time_dt is the ISO form.
    ts = _to_str(_first(raw.get("time_dt"), _dig(raw, "metadata", "original_time")))
    if ts is None and raw.get("time"):
        try:
            import datetime as _dt
            ts = _dt.datetime.utcfromtimestamp(float(raw["time"]) / 1000).isoformat() + "Z"
        except Exception:
            pass

    return {
        "source": "ocsf",
        "rule_id": _to_str(rule_id),
        "rule_desc": _to_str(rule_desc),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(src_ip),
        "src_user": _to_str(src_user),
        "target": _to_str(target),
        "file_hash": _to_str(file_hash),
        "timestamp": ts,
        "raw": raw,
    }


# Azure Monitor common alert schema severity ("Sev0" critical .. "Sev4" verbose)
# → sift 0-15 scale.
_AZURE_MONITOR_SEVERITY_LEVELS = {
    "sev0": 15,
    "sev1": 12,
    "sev2": 8,
    "sev3": 4,
    "sev4": 1,
}


def normalize_azure_monitor(raw):
    """
    Turn an Azure Monitor common alert schema payload — the Action-Group-webhook
    format used by KQL-based scheduled analytics rules (Azure Monitor, and
    Sentinel analytics rules that fire through Azure Monitor rather than the
    Microsoft Graph Security API) — into sift's flat shape.

    Distinct from Sentinel *incidents* delivered via the Graph Security API,
    which already normalise through normalize_m365. Returns None unless the
    payload carries the common-schema marker.
    """
    if not isinstance(raw, dict):
        return None
    if raw.get("schemaId") != "azureMonitorCommonAlertSchema":
        return None

    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    essentials = data.get("essentials") if isinstance(data.get("essentials"), dict) else {}
    alert_context = data.get("alertContext") if isinstance(data.get("alertContext"), dict) else {}

    severity_name = str(essentials.get("severity") or "").lower()
    level = _AZURE_MONITOR_SEVERITY_LEVELS.get(severity_name, 0)
    severity_detail = (
        f"Azure Monitor severity '{essentials.get('severity')}' -> level {level} of 15"
        if severity_name else "Azure Monitor alert carried no severity"
    )

    targets = essentials.get("alertTargetIDs")
    target = targets[0] if isinstance(targets, list) and targets else None

    return {
        "source": "azure_monitor",
        "rule_id": _to_str(essentials.get("alertId")),
        "rule_desc": _to_str(_first(essentials.get("alertRule"), alert_context.get("description"))),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": None,
        "src_user": None,
        "target": _to_str(target),
        "file_hash": None,
        "timestamp": raw.get("timestamp") or essentials.get("firedDateTime"),
        "raw": raw,
    }


# Google SecOps (Chronicle) detection severity → sift 0-15 scale. Not every
# detection carries this field; see normalize_google_secops.
_GOOGLE_SECOPS_SEVERITY_LEVELS = {
    "critical": 15,
    "high": 12,
    "medium": 8,
    "low": 4,
    "informational": 1,
}


def _secops_detection_field(fields, key):
    """Look up a value by key in Chronicle's detectionFields — a list of
    {"key": ..., "value": ...} pairs rather than a plain dict."""
    if not isinstance(fields, list):
        return None
    for f in fields:
        if isinstance(f, dict) and f.get("key") == key:
            return f.get("value")
    return None


def normalize_google_secops(raw):
    """
    Turn a Google Security Operations (Chronicle) rule-detection webhook into
    sift's flat shape.

    Chronicle detections don't consistently carry a top-level severity field;
    when absent this defaults to level 8 — a documented gap, since most
    detections still carry enough rule context to be worth triaging. Returns
    None unless the payload carries the RULE_DETECTION marker with a non-empty
    detection list.
    """
    if not isinstance(raw, dict):
        return None
    if raw.get("type") != "RULE_DETECTION" or not isinstance(raw.get("detection"), list):
        return None
    if not raw["detection"] or not isinstance(raw["detection"][0], dict):
        return None
    detection = raw["detection"][0]

    severity_name = str(detection.get("severity") or "").lower()
    if severity_name in _GOOGLE_SECOPS_SEVERITY_LEVELS:
        level = _GOOGLE_SECOPS_SEVERITY_LEVELS[severity_name]
        severity_detail = f"Google SecOps severity '{severity_name}' -> level {level} of 15"
    else:
        level = 8
        severity_detail = "Google SecOps detection carried no severity; defaulted to level 8 of 15"

    fields = detection.get("detectionFields")

    return {
        "source": "google_secops",
        "rule_id": _to_str(detection.get("ruleId")),
        "rule_desc": _to_str(_first(detection.get("ruleName"), detection.get("description"))),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(_secops_detection_field(fields, "principal_ip")),
        "src_user": _to_str(_secops_detection_field(fields, "principal_user_userid")),
        "target": _to_str(_secops_detection_field(fields, "target_hostname")),
        "file_hash": _to_str(_secops_detection_field(fields, "target_file_sha256")),
        "timestamp": raw.get("detectionTime") or raw.get("createdTime"),
        "raw": raw,
    }


# Zeek notice-type prefixes (before "::") or exact note values → sift 0-15
# scale. Zeek has no native severity field; notices are inherently "worth a
# glance," so even the default is mid-tier, never noise-tier.
_ZEEK_NOTE_SEVERITY = {
    "Intel::": 12,
    "Scan::": 8,
    "SSL::Invalid_Server_Cert": 6,
}
_ZEEK_DEFAULT_SEVERITY = 6


def _zeek_note_level(note):
    if note in _ZEEK_NOTE_SEVERITY:
        return _ZEEK_NOTE_SEVERITY[note]
    prefix = note.split("::", 1)[0] + "::" if "::" in note else note
    return _ZEEK_NOTE_SEVERITY.get(prefix, _ZEEK_DEFAULT_SEVERITY)


def normalize_zeek(raw):
    """
    Turn a Zeek notice.log entry (JSON writer output) into sift's flat shape.

    Zeek's JSON logs use flattened dotted keys rather than nested objects —
    "id.orig_h" is a literal top-level key, not raw["id"]["orig_h"]. Zeek has
    no native severity field, so notice types are scored via a static table
    keyed by note-type prefix (see _ZEEK_NOTE_SEVERITY), defaulting to a
    mid-tier level. Returns None unless the payload carries both markers.
    """
    if not isinstance(raw, dict):
        return None
    if "note" not in raw or "id.orig_h" not in raw:
        return None

    note = str(raw.get("note") or "")
    level = _zeek_note_level(note)
    severity_detail = f"Zeek notice '{note}' -> level {level} of 15"

    ts = None
    if raw.get("ts") is not None:
        try:
            import datetime as _dt
            ts = _dt.datetime.utcfromtimestamp(float(raw["ts"])).isoformat() + "Z"
        except Exception:
            pass

    return {
        "source": "zeek",
        "rule_id": _to_str(note),
        "rule_desc": _to_str(_first(raw.get("msg"), raw.get("sub"))),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(raw.get("id.orig_h")),
        "src_user": None,
        "target": _to_str(raw.get("id.resp_h")),
        "file_hash": None,
        "timestamp": ts,
        "raw": raw,
    }


# Sysmon EventID → human event-type name (for rule_desc) and a baseline
# severity. Sysmon has no native severity; specific-signal scoring (LOLBin,
# process-lineage, DNS-tunneling) happens downstream in checks.py, so this is
# just a coarse baseline — higher for EventIDs that are inherently more
# suspicious regardless of content (CreateRemoteThread, ProcessTampering).
_SYSMON_EVENT_NAMES = {
    1: "ProcessCreate",
    3: "NetworkConnect",
    7: "ImageLoad",
    8: "CreateRemoteThread",
    10: "ProcessAccess",
    11: "FileCreate",
    22: "DnsQuery",
    25: "ProcessTampering",
}
_SYSMON_EVENT_SEVERITY = {
    1: 4,
    3: 4,
    7: 3,
    8: 12,
    10: 10,
    11: 3,
    22: 4,
    25: 12,
}
_SYSMON_DEFAULT_SEVERITY = 5


def normalize_sysmon(raw):
    """
    Turn a raw Sysmon EventID/EventData JSON record into sift's flat shape.

    Targets raw collector output (e.g. an evtx-to-JSON conversion or a custom
    NXLog pipeline), not the Winlogbeat/ECS Sysmon module — that already
    carries "@timestamp" and normalizes through normalize_elastic instead.

    Populates image, command_line, parent_process, and dns_query on the
    returned dict — extra keys beyond the standard shape, not persisted as
    dedicated DB columns (recoverable via raw_json like everything else) —
    for the LOLBin/process-lineage/DNS-tunneling scoring signals to read.
    """
    if not isinstance(raw, dict):
        return None
    if "EventID" in raw and "Image" in raw:
        data = raw
    else:
        data = raw.get("Event", {}).get("EventData", {})
    if not isinstance(data, dict) or "EventID" not in data:
        return None

    try:
        event_id = int(data["EventID"])
    except (TypeError, ValueError):
        return None

    event_name = _SYSMON_EVENT_NAMES.get(event_id, f"EventID{event_id}")
    level = _SYSMON_EVENT_SEVERITY.get(event_id, _SYSMON_DEFAULT_SEVERITY)
    severity_detail = f"Sysmon {event_name} (EventID {event_id}) -> level {level} of 15"

    image = data.get("Image")
    desc = _first(f"{event_name}: {image}" if image else None, event_name)
    computer = _first(raw.get("Computer"), data.get("Computer"))

    return {
        "source": "sysmon",
        "rule_id": _to_str(event_id),
        "rule_desc": _to_str(desc),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": None,
        "src_user": _to_str(data.get("User")),
        "target": _to_str(computer),
        "file_hash": _to_str(data.get("Hashes")),
        "timestamp": data.get("UtcTime"),
        "image": _to_str(image),
        "command_line": _to_str(data.get("CommandLine")),
        "parent_process": _to_str(data.get("ParentImage")),
        "dns_query": _to_str(data.get("QueryName")) if event_id == 22 else None,
        "raw": raw,
    }


# PAN-OS THREAT log severity → sift 0-15 scale.
_PALOALTO_SEVERITY_LEVELS = {
    "critical": 15,
    "high": 12,
    "medium": 8,
    "low": 4,
    "informational": 1,
}


def normalize_paloalto(raw):
    """
    Turn a Palo Alto Networks PAN-OS THREAT log entry (JSON export via a log
    forwarding profile) into sift's flat shape.

    Returns None unless the payload's type is "THREAT" — traffic/system/config
    log types carry no threat signal and would just add noise.
    """
    if not isinstance(raw, dict):
        return None
    if raw.get("type") != "THREAT":
        return None

    severity_name = str(raw.get("severity") or "").lower()
    level = _PALOALTO_SEVERITY_LEVELS.get(severity_name, 0)
    severity_detail = (
        f"Palo Alto severity '{severity_name}' -> level {level} of 15"
        if severity_name else "Palo Alto alert carried no severity"
    )

    threat_id = _first(raw.get("threatid"), raw.get("threat_id"))
    threat_name = _first(raw.get("threat-name"), raw.get("threat_name"), raw.get("threatname"))

    return {
        "source": "paloalto",
        "rule_id": _to_str(_first(threat_id, raw.get("rule"))),
        "rule_desc": _to_str(_first(threat_name, raw.get("rule"))),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(raw.get("src")),
        "src_user": _to_str(raw.get("srcuser")),
        "target": _to_str(raw.get("dst")),
        "file_hash": _to_str(raw.get("filedigest")),
        "timestamp": _first(raw.get("receive_time"), raw.get("generated_time"), raw.get("time_generated")),
        "raw": raw,
    }


# FortiGate syslog "level" severity names → sift 0-15 scale.
_FORTINET_LEVEL_SEVERITY = {
    "emergency": 15,
    "alert": 14,
    "critical": 13,
    "error": 10,
    "warning": 7,
    "notice": 5,
    "information": 3,
    "debug": 1,
}


def normalize_fortinet(raw):
    """
    Turn a FortiGate UTM/IPS log entry (JSON via FortiAnalyzer or syslog JSON)
    into sift's flat shape.

    Returns None unless the payload carries FortiGate's device-id + log
    description markers.
    """
    if not isinstance(raw, dict):
        return None
    if "devid" not in raw or "logdesc" not in raw:
        return None

    level_name = str(raw.get("level") or "").lower()
    level = _FORTINET_LEVEL_SEVERITY.get(level_name, 0)
    severity_detail = (
        f"FortiGate level '{level_name}' -> level {level} of 15"
        if level_name else "FortiGate alert carried no severity level"
    )

    return {
        "source": "fortinet",
        "rule_id": _to_str(_first(raw.get("attackid"), raw.get("logid"))),
        "rule_desc": _to_str(_first(raw.get("attack"), raw.get("logdesc"))),
        "rule_level": level,
        "severity_detail": severity_detail,
        "src_ip": _to_str(raw.get("srcip")),
        "src_user": _to_str(raw.get("user")),
        "target": _to_str(raw.get("dstip")),
        "file_hash": None,
        "timestamp": _first(raw.get("eventtime"), raw.get("date")),
        "raw": raw,
    }


# Source name (as set by each normaliser above) → its normaliser. Lets the
# enrichment worker rebuild a normalised alert from a stored alert's source +
# raw payload after a restart, without the original in-memory object.
NORMALIZERS_BY_SOURCE = {
    "wazuh": normalize_wazuh,
    "suricata": normalize_suricata,
    "elastic": normalize_elastic,
    "guardduty": normalize_guardduty,
    "m365": normalize_m365,
    "crowdstrike": normalize_crowdstrike,
    "osquery": normalize_osquery,
    "ocsf": normalize_ocsf,
    "azure_monitor": normalize_azure_monitor,
    "google_secops": normalize_google_secops,
    "zeek": normalize_zeek,
    "sysmon": normalize_sysmon,
    "paloalto": normalize_paloalto,
    "fortinet": normalize_fortinet,
    "generic": normalize_generic,
}


def reconstruct_alert(source, raw_json):
    """Rebuild the flat alert dict from a stored alert's ``source`` and its raw
    payload (a JSON string or already-parsed dict). Returns None if the source
    is unknown or the payload no longer normalises — the caller treats that as
    "nothing to enrich" rather than an error.
    """
    fn = NORMALIZERS_BY_SOURCE.get(source)
    if fn is None:
        return None
    if isinstance(raw_json, str):
        try:
            raw = json.loads(raw_json)
        except (ValueError, TypeError):
            return None
    else:
        raw = raw_json
    if not isinstance(raw, dict):
        return None
    return fn(raw)
