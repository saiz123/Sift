import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_zeek


def _event(**overrides):
    base = {
        "ts": 1783958400.123456,
        "uid": "C4x2Vs2rGvNyeWpX4h",
        "id.orig_h": "192.168.4.129",
        "id.orig_p": 52344,
        "id.resp_h": "45.146.165.37",
        "id.resp_p": 445,
        "note": "Scan::Address_Scan",
        "msg": "192.168.4.129 scanned at least 15 unique hosts on port 445/tcp",
        "sub": "",
        "actions": ["Notice::ACTION_LOG"],
    }
    base.update(overrides)
    return base


class TestNormalizeZeek(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_zeek(_event())
        self.assertEqual(alert["source"], "zeek")
        self.assertEqual(alert["rule_id"], "Scan::Address_Scan")
        self.assertEqual(alert["rule_desc"], "192.168.4.129 scanned at least 15 unique hosts on port 445/tcp")
        self.assertEqual(alert["rule_level"], 8)
        self.assertEqual(alert["src_ip"], "192.168.4.129")
        self.assertEqual(alert["target"], "45.146.165.37")
        self.assertIsNone(alert["src_user"])
        self.assertIsNone(alert["file_hash"])

    def test_note_prefix_severity_mapping(self):
        cases = [
            ("Intel::Malicious_IP_Seen", 12),
            ("Scan::Port_Scan", 8),
            ("SSL::Invalid_Server_Cert", 6),
            ("Unmapped::Something_New", 6),
        ]
        for note, expected_level in cases:
            with self.subTest(note=note):
                alert = normalize_zeek(_event(note=note))
                self.assertEqual(alert["rule_level"], expected_level)

    def test_rule_desc_falls_back_to_sub(self):
        alert = normalize_zeek(_event(msg=None, sub="fallback detail"))
        self.assertEqual(alert["rule_desc"], "fallback detail")

    def test_timestamp_becomes_iso(self):
        alert = normalize_zeek(_event())
        self.assertTrue(alert["timestamp"].endswith("Z"))
        self.assertTrue(alert["timestamp"].startswith("20"))

    def test_missing_note_returns_none(self):
        raw = _event()
        del raw["note"]
        self.assertIsNone(normalize_zeek(raw))

    def test_missing_id_orig_h_returns_none(self):
        raw = _event()
        del raw["id.orig_h"]
        self.assertIsNone(normalize_zeek(raw))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_zeek("not a dict"))
        self.assertIsNone(normalize_zeek(None))


if __name__ == "__main__":
    unittest.main()
