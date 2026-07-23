import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_elastic
from sift.core import attack


def _doc(**overrides):
    base = {
        "@timestamp": "2026-07-13T03:14:00.000Z",
        "rule": {
            "id": "rule-uuid-1",
            "name": "Suspicious PowerShell Execution",
            "description": "Encoded PowerShell command detected",
            "severity": "high",
        },
        "event": {"risk_score": 73},
        "source": {"ip": "185.220.101.34"},
        "destination": {"ip": "10.0.0.5"},
        "host": {"name": "ws-042"},
        "user": {"name": "m.rivera"},
        "file": {"hash": {"sha256": "abc123"}},
    }
    base.update(overrides)
    return base


class TestNormalizeElastic(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_elastic(_doc())
        self.assertEqual(alert["source"], "elastic")
        self.assertEqual(alert["rule_id"], "rule-uuid-1")
        self.assertEqual(alert["rule_desc"], "Encoded PowerShell command detected")
        self.assertEqual(alert["src_ip"], "185.220.101.34")
        self.assertEqual(alert["src_user"], "m.rivera")
        self.assertEqual(alert["target"], "ws-042")
        self.assertEqual(alert["file_hash"], "abc123")
        self.assertEqual(alert["timestamp"], "2026-07-13T03:14:00.000Z")

    def test_target_falls_back_to_destination_ip(self):
        raw = _doc(host={})
        self.assertEqual(normalize_elastic(raw)["target"], "10.0.0.5")

    def test_severity_label_mapping(self):
        for label, expected in (("low", 4), ("medium", 8), ("high", 12), ("critical", 15)):
            alert = normalize_elastic(_doc(rule={"severity": label}))
            self.assertEqual(alert["rule_level"], expected)
            self.assertIn(label, alert["severity_detail"])

    def test_falls_back_to_risk_score_when_no_severity_label(self):
        raw = _doc(rule={"id": "r1"}, event={"risk_score": 50})
        alert = normalize_elastic(raw)
        self.assertEqual(alert["rule_level"], 8)
        self.assertIn("risk score", alert["severity_detail"])

    def test_falls_back_to_event_severity_when_nothing_else(self):
        raw = _doc(rule={"id": "r1"}, event={"severity": 30})
        alert = normalize_elastic(raw)
        self.assertEqual(alert["rule_level"], 4)  # 30/100*15 = 4.5 -> 4 (banker's rounding to even)
        self.assertIn("event severity", alert["severity_detail"])

    def test_no_severity_information_defaults_to_zero(self):
        raw = _doc(rule={"id": "r1"}, event={})
        alert = normalize_elastic(raw)
        self.assertEqual(alert["rule_level"], 0)
        self.assertIn("no severity field", alert["severity_detail"])

    def test_rule_id_falls_back_to_uuid(self):
        raw = _doc(rule={"uuid": "u-9", "severity": "low"})
        self.assertEqual(normalize_elastic(raw)["rule_id"], "u-9")

    def test_file_hash_falls_back_through_hash_algorithms(self):
        raw = _doc(file={"hash": {"md5": "m1"}})
        self.assertEqual(normalize_elastic(raw)["file_hash"], "m1")
        raw2 = _doc(file={"hash": {"sha1": "s1"}})
        self.assertEqual(normalize_elastic(raw2)["file_hash"], "s1")

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_elastic("not a dict"))
        self.assertIsNone(normalize_elastic(None))
        self.assertIsNone(normalize_elastic([1, 2, 3]))

    def test_attack_native_technique_extraction(self):
        raw = _doc(threat=[{"technique": {"id": ["T1059.001"]}}])
        tags = attack.map_techniques({"rule_desc": "", "raw": raw})
        self.assertIn("T1059.001", [t["id"] for t in tags])


if __name__ == "__main__":
    unittest.main()
