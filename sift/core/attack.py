"""
MITRE ATT&CK technique tagging.

Every alert gets zero or more technique tags — a stable ID like T1110 plus its
human name — shown on the receipt and the alert facts. Tags never move the
score; they translate the alert into the vocabulary SOC teams already speak,
so an analyst (or a downstream tool) can pivot from "noisy rule 5710" to
"Brute Force activity against this host".

Three sources, in order of trust:

  1. The alert itself. Wazuh rules carry `rule.mitre.id`, Elastic ECS
     documents carry `threat.technique.id`, Microsoft Graph alerts carry
     `mitreTechniques`. If the source already did the mapping, use it.
  2. Your own mapping. `ATTACK_RULE_MAP` in config.py pins a rule_id to
     techniques — for in-house rules whose descriptions say nothing useful.
  3. Keyword fallback. A curated table of description keywords → techniques,
     extendable via `ATTACK_EXTRA_KEYWORDS` in config.py.

All of it is plain data in this file and config.py — no model, no API, no
subscription, same as every other sift signal.
"""

import re

import config

# Names for every technique this module can emit (and the common ones a
# source is likely to hand us natively). Unknown IDs still get tagged — they
# just render without a name.
TECHNIQUE_NAMES = {
    "T1003": "OS Credential Dumping",
    "T1014": "Rootkit",
    "T1021": "Remote Services",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.004": "Remote Services: SSH",
    "T1041": "Exfiltration Over C2 Channel",
    "T1046": "Network Service Discovery",
    "T1053": "Scheduled Task/Job",
    "T1055": "Process Injection",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1068": "Exploitation for Privilege Escalation",
    "T1070": "Indicator Removal",
    "T1071": "Application Layer Protocol",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1078": "Valid Accounts",
    "T1090": "Proxy",
    "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1136": "Create Account",
    "T1190": "Exploit Public-Facing Application",
    "T1197": "BITS Jobs",
    "T1204": "User Execution",
    "T1218.005": "System Binary Proxy Execution: Mshta",
    "T1218.010": "System Binary Proxy Execution: Regsvr32",
    "T1218.011": "System Binary Proxy Execution: Rundll32",
    "T1486": "Data Encrypted for Impact",
    "T1489": "Service Stop",
    "T1505.003": "Server Software Component: Web Shell",
    "T1543": "Create or Modify System Process",
    "T1547": "Boot or Logon Autostart Execution",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1550.002": "Use Alternate Authentication Material: Pass the Hash",
    "T1558": "Steal or Forge Kerberos Tickets",
    "T1562": "Impair Defenses",
    "T1566": "Phishing",
}

# Keyword fallback: matched case-insensitively as substrings of the alert's
# rule description. Order doesn't matter; every match tags the alert.
KEYWORD_TECHNIQUES = {
    "brute force": "T1110",
    "brute-force": "T1110",
    "password guess": "T1110",
    "multiple authentication failures": "T1110",
    "multiple failed logins": "T1110",
    "credential dump": "T1003",
    "mimikatz": "T1003",
    "lsass": "T1003",
    "powershell": "T1059.001",
    "scheduled task": "T1053",
    "cron job": "T1053",
    "new user": "T1136",
    "account created": "T1136",
    "useradd": "T1136",
    "account manipulat": "T1098",
    "privilege escalation": "T1548",
    "sudo ": "T1548",
    "sql injection": "T1190",
    "web attack": "T1190",
    "phishing": "T1566",
    "ransomware": "T1486",
    "files encrypted": "T1486",
    "exfiltrat": "T1041",
    "command and control": "T1071",
    "c2 ": "T1071",
    "beacon": "T1071",
    "botnet": "T1071",
    "port scan": "T1046",
    "network scan": "T1046",
    "nmap": "T1046",
    "registry run key": "T1547",
    "log cleared": "T1070",
    "log deleted": "T1070",
    "audit log": "T1070",
    "rootkit": "T1014",
    "kerberoast": "T1558",
    "pass the hash": "T1550.002",
    "pass-the-hash": "T1550.002",
    "web shell": "T1505.003",
    "webshell": "T1505.003",
    "process injection": "T1055",
    "createremotethread": "T1055",
    "process hollowing": "T1055",
    "impossible travel": "T1078",
    "mshta": "T1218.005",
    "regsvr32": "T1218.010",
    "rundll32": "T1218.011",
    "bitsadmin": "T1197",
    "bits job": "T1197",
    "certutil": "T1105",
    "dns tunnel": "T1071.004",
    "dns tunneling": "T1071.004",
    "scanned": "T1046",
    "disabled antivirus": "T1562",
    "defender disabled": "T1562",
    "service stopped": "T1489",
    "rdp": "T1021.001",
    "remote desktop": "T1021.001",
    "sshd": "T1021.004",
    "ssh login": "T1021.004",
}

_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _native_techniques(raw):
    """Technique IDs the source itself put on the alert, if any."""
    if not isinstance(raw, dict):
        return []
    found = []

    # Wazuh: rule.mitre = {"id": ["T1110"], "technique": ["Brute Force"], ...}
    rule = raw.get("rule")
    if isinstance(rule, dict) and isinstance(rule.get("mitre"), dict):
        found.extend(_as_list(rule["mitre"].get("id")))

    # Elastic ECS: threat.technique.id — scalar or list, or a list of threats.
    for threat in _as_list(raw.get("threat")):
        if isinstance(threat, dict) and isinstance(threat.get("technique"), dict):
            found.extend(_as_list(threat["technique"].get("id")))

    # Microsoft Graph Security: mitreTechniques = ["T1110", ...]
    found.extend(_as_list(raw.get("mitreTechniques")))

    # OCSF: attacks = [{"technique": {"uid": "T1110", "name": ...}, ...}],
    # at the top level or under finding_info.
    finding = raw.get("finding_info")
    attacks = _as_list(raw.get("attacks")) + (
        _as_list(finding.get("attacks")) if isinstance(finding, dict) else []
    )
    for entry in attacks:
        if isinstance(entry, dict) and isinstance(entry.get("technique"), dict):
            uid = entry["technique"].get("uid")
            if uid:
                found.append(uid)

    # Google SecOps (Chronicle): YARA-L rules sometimes tag a detection with
    # MITRE data in detection[].ruleLabels — not a standardized shape across
    # rule authors, so this is best-effort: either a bare technique-ID string,
    # or a {"key": ..., "value": ...} pair whose key mentions "mitre". Any
    # candidate that isn't a real technique ID is silently dropped by the
    # final validation below, so a wrong guess here is harmless.
    for detection in _as_list(raw.get("detection")):
        if not isinstance(detection, dict):
            continue
        for label in _as_list(detection.get("ruleLabels")):
            if isinstance(label, str):
                found.append(label)
            elif isinstance(label, dict) and "mitre" in str(label.get("key", "")).lower():
                found.append(label.get("value"))

    return [str(t).upper() for t in found if t]


def map_techniques(alert):
    """
    Return the alert's ATT&CK tags as [{"id": "T1110", "name": "Brute Force"}].
    Never raises; an alert that maps to nothing returns [].
    """
    if not getattr(config, "ENABLE_ATTACK_TAGGING", True):
        return []

    ids = []

    ids.extend(_native_techniques(alert.get("raw")))

    rule_map = getattr(config, "ATTACK_RULE_MAP", {}) or {}
    ids.extend(_as_list(rule_map.get(str(alert.get("rule_id") or ""))))

    desc = (alert.get("rule_desc") or "").lower()
    if desc:
        keywords = dict(KEYWORD_TECHNIQUES)
        keywords.update(getattr(config, "ATTACK_EXTRA_KEYWORDS", {}) or {})
        for keyword, technique_id in keywords.items():
            if keyword in desc:
                ids.append(technique_id)

    seen = set()
    tags = []
    for tid in ids:
        tid = str(tid).upper().strip()
        if not _TECHNIQUE_ID_RE.match(tid) or tid in seen:
            continue
        seen.add(tid)
        tags.append({"id": tid, "name": TECHNIQUE_NAMES.get(tid, "")})
    return tags
