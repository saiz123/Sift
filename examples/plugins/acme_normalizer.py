"""
Example normalizer plugin: ingest a custom alert format at POST /webhook/acme.

Copy into plugins/ to activate. A normalizer has the same contract as
sift/core/normalize.py: take the posted JSON, return a flat dict with sift's
standard keys — or None to skip the event.

The fictional "acme" format this parses:

    {"id": "A-17", "msg": "Brute force on VPN", "sev": 4,
     "ip": "203.0.113.9", "user": "jdoe", "host": "vpn-gw-01",
     "when": "2026-07-12T03:14:00Z"}

sev is 0-5, so it is scaled onto sift's 0-15 severity scale.
"""


def normalize_acme(raw):
    if not isinstance(raw, dict) or "msg" not in raw:
        return None
    sev = raw.get("sev")
    level = round(float(sev) / 5 * 15) if isinstance(sev, (int, float)) else 0
    return {
        "source": "acme",
        "rule_id": str(raw.get("id") or ""),
        "rule_desc": raw.get("msg"),
        "rule_level": level,
        "severity_detail": f"acme severity {sev} of 5 → level {level} of 15",
        "src_ip": raw.get("ip"),
        "src_user": raw.get("user"),
        "target": raw.get("host"),
        "file_hash": None,
        "timestamp": raw.get("when"),
        "raw": raw,
    }


def register(sift):
    sift.add_normalizer("/webhook/acme", normalize_acme)
