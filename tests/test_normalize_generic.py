import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.dirname(__file__))

import config
from sift.core.normalize import normalize_generic


class TestNormalizeGeneric(unittest.TestCase):

    def setUp(self):
        self._orig_map = config.GENERIC_FIELD_MAP

    def tearDown(self):
        config.GENERIC_FIELD_MAP = self._orig_map

    def test_default_field_map(self):
        raw = {
            "alert": {"id": "rule-1", "name": "Suspicious login", "severity": 7},
            "source": {"ip": "1.2.3.4"},
            "user": {"name": "bob"},
            "host": {"name": "host1"},
            "file": {"hash": {"sha256": "abc123"}},
            "timestamp": "2026-07-13T00:00:00Z",
        }
        alert = normalize_generic(raw)
        self.assertEqual(alert["source"], "generic")
        self.assertEqual(alert["rule_id"], "rule-1")
        self.assertEqual(alert["rule_desc"], "Suspicious login")
        self.assertEqual(alert["src_ip"], "1.2.3.4")
        self.assertEqual(alert["src_user"], "bob")
        self.assertEqual(alert["target"], "host1")
        self.assertEqual(alert["file_hash"], "abc123")
        self.assertEqual(alert["timestamp"], "2026-07-13T00:00:00Z")
        # default severity_max is 10, so 7/10*15 = 10.5 -> 10 (banker's rounding to even)
        self.assertEqual(alert["rule_level"], 10)

    def test_custom_field_map(self):
        config.GENERIC_FIELD_MAP = {
            "rule_id": "detection.id",
            "rule_desc": "detection.name",
            "src_ip": "network.src",
            "src_user": "identity.user",
            "target": "asset.hostname",
            "file_hash": "artifact.sha256",
            "timestamp": "detected_at",
            "severity": "detection.score",
            "severity_max": 100,
        }
        raw = {
            "detection": {"id": "d-1", "name": "Malware found", "score": 50},
            "network": {"src": "9.9.9.9"},
            "identity": {"user": "eve"},
            "asset": {"hostname": "ws-9"},
            "artifact": {"sha256": "deadbeef"},
            "detected_at": "2026-07-13T00:00:00Z",
        }
        alert = normalize_generic(raw)
        self.assertEqual(alert["rule_id"], "d-1")
        self.assertEqual(alert["src_ip"], "9.9.9.9")
        self.assertEqual(alert["target"], "ws-9")
        self.assertEqual(alert["file_hash"], "deadbeef")
        self.assertEqual(alert["rule_level"], 8)  # 50/100*15 = 7.5 -> 8

    def test_missing_severity_defaults_to_zero(self):
        raw = {"alert": {"id": "rule-1", "name": "no severity here"}}
        alert = normalize_generic(raw)
        self.assertEqual(alert["rule_level"], 0)
        self.assertIn("no severity field configured", alert["severity_detail"])

    def test_missing_fields_return_none_gracefully(self):
        alert = normalize_generic({})
        self.assertIsNone(alert["rule_id"])
        self.assertIsNone(alert["src_ip"])
        self.assertIsNone(alert["target"])

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_generic("not a dict"))
        self.assertIsNone(normalize_generic(None))


if __name__ == "__main__":
    unittest.main()
