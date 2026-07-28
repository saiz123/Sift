import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_google_secops


def _fields(**overrides):
    base = {
        "principal_hostname": "ws-1042",
        "principal_ip": "10.0.5.22",
        "principal_user_userid": "j.doe",
        "target_hostname": "ws-1042",
    }
    base.update(overrides)
    return [{"key": k, "value": v} for k, v in base.items() if v is not None]


def _event(severity="HIGH", detection_overrides=None, fields=None):
    detection = {
        "ruleId": "ru_abcdef12-3456",
        "ruleName": "Suspicious PowerShell Encoded Command",
        "description": "Detects base64-encoded PowerShell execution.",
        "severity": severity,
        "urlBackToProduct": "https://chronicle.security/detection/de_123",
        "detectionFields": _fields() if fields is None else fields,
    }
    if detection_overrides:
        detection.update(detection_overrides)
    return {
        "id": "de_1234567890abcdef",
        "type": "RULE_DETECTION",
        "createdTime": "2026-07-28T10:00:00Z",
        "detectionTime": "2026-07-28T09:58:00Z",
        "detection": [detection],
        "collectionElements": [],
    }


class TestNormalizeGoogleSecops(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_google_secops(_event())
        self.assertEqual(alert["source"], "google_secops")
        self.assertEqual(alert["rule_id"], "ru_abcdef12-3456")
        self.assertEqual(alert["rule_desc"], "Suspicious PowerShell Encoded Command")
        self.assertEqual(alert["rule_level"], 12)
        self.assertEqual(alert["src_ip"], "10.0.5.22")
        self.assertEqual(alert["src_user"], "j.doe")
        self.assertEqual(alert["target"], "ws-1042")

    def test_severity_mapping(self):
        cases = [
            ("CRITICAL", 15), ("HIGH", 12), ("MEDIUM", 8),
            ("LOW", 4), ("INFORMATIONAL", 1),
        ]
        for severity, expected_level in cases:
            with self.subTest(severity=severity):
                alert = normalize_google_secops(_event(severity=severity))
                self.assertEqual(alert["rule_level"], expected_level)

    def test_severity_is_case_insensitive(self):
        alert = normalize_google_secops(_event(severity="critical"))
        self.assertEqual(alert["rule_level"], 15)

    def test_missing_severity_defaults_to_level_8(self):
        alert = normalize_google_secops(_event(severity=""))
        self.assertEqual(alert["rule_level"], 8)
        self.assertIn("no severity", alert["severity_detail"])

    def test_unrecognised_severity_defaults_to_level_8(self):
        alert = normalize_google_secops(_event(severity="URGENT"))
        self.assertEqual(alert["rule_level"], 8)

    def test_rule_desc_falls_back_to_description(self):
        alert = normalize_google_secops(_event(detection_overrides={"ruleName": None}))
        self.assertEqual(alert["rule_desc"], "Detects base64-encoded PowerShell execution.")

    def test_missing_detection_fields_leaves_entities_none(self):
        alert = normalize_google_secops(_event(fields=[]))
        self.assertIsNone(alert["src_ip"])
        self.assertIsNone(alert["src_user"])
        self.assertIsNone(alert["target"])
        self.assertIsNone(alert["file_hash"])

    def test_non_rule_detection_type_returns_none(self):
        raw = _event()
        raw["type"] = "SOMETHING_ELSE"
        self.assertIsNone(normalize_google_secops(raw))

    def test_missing_detection_list_returns_none(self):
        raw = _event()
        del raw["detection"]
        self.assertIsNone(normalize_google_secops(raw))

    def test_empty_detection_list_returns_none(self):
        raw = _event()
        raw["detection"] = []
        self.assertIsNone(normalize_google_secops(raw))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_google_secops("not a dict"))
        self.assertIsNone(normalize_google_secops(None))


if __name__ == "__main__":
    unittest.main()
