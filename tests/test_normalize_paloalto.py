import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_paloalto


def _event(**overrides):
    base = {
        "type": "THREAT",
        "subtype": "vulnerability",
        "receive_time": "2026/07/28 10:22:15",
        "src": "203.0.113.77",
        "dst": "10.0.4.15",
        "srcuser": "corp\\a.chen",
        "rule": "Allow-Outbound-Web",
        "threatid": "40033",
        "threat-name": "SQL Injection Attempt",
        "severity": "critical",
        "action": "reset-both",
    }
    base.update(overrides)
    return base


class TestNormalizePaloalto(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_paloalto(_event())
        self.assertEqual(alert["source"], "paloalto")
        self.assertEqual(alert["rule_id"], "40033")
        self.assertEqual(alert["rule_desc"], "SQL Injection Attempt")
        self.assertEqual(alert["rule_level"], 15)
        self.assertEqual(alert["src_ip"], "203.0.113.77")
        self.assertEqual(alert["src_user"], "corp\\a.chen")
        self.assertEqual(alert["target"], "10.0.4.15")

    def test_severity_mapping(self):
        cases = [
            ("critical", 15), ("high", 12), ("medium", 8),
            ("low", 4), ("informational", 1),
        ]
        for severity, expected_level in cases:
            with self.subTest(severity=severity):
                alert = normalize_paloalto(_event(severity=severity))
                self.assertEqual(alert["rule_level"], expected_level)

    def test_unrecognised_severity_defaults_to_zero(self):
        alert = normalize_paloalto(_event(severity="extreme"))
        self.assertEqual(alert["rule_level"], 0)

    def test_missing_severity(self):
        alert = normalize_paloalto(_event(severity=""))
        self.assertEqual(alert["rule_level"], 0)
        self.assertIn("no severity", alert["severity_detail"])

    def test_rule_id_falls_back_to_rule_name_when_no_threatid(self):
        alert = normalize_paloalto(_event(threatid=None))
        self.assertEqual(alert["rule_id"], "Allow-Outbound-Web")

    def test_rule_desc_falls_back_to_rule_name_when_no_threat_name(self):
        alert = normalize_paloalto(_event(**{"threat-name": None}))
        self.assertEqual(alert["rule_desc"], "Allow-Outbound-Web")

    def test_file_hash_from_filedigest(self):
        alert = normalize_paloalto(_event(filedigest="abc123def456"))
        self.assertEqual(alert["file_hash"], "abc123def456")

    def test_non_threat_type_returns_none(self):
        alert = normalize_paloalto(_event(type="TRAFFIC"))
        self.assertIsNone(alert)

    def test_missing_type_returns_none(self):
        raw = _event()
        del raw["type"]
        self.assertIsNone(normalize_paloalto(raw))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_paloalto("not a dict"))
        self.assertIsNone(normalize_paloalto(None))


if __name__ == "__main__":
    unittest.main()
