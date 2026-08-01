import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_fortinet


def _event(**overrides):
    base = {
        "date": "2026-07-28",
        "eventtime": 1783953005,
        "devid": "FGT60F1234567890",
        "devname": "fw-branch-01",
        "logid": "0419016384",
        "type": "utm",
        "subtype": "ips",
        "level": "alert",
        "srcip": "198.51.100.23",
        "dstip": "10.0.6.40",
        "user": "n/a",
        "attack": "MS.SMB.Server.SMBv1.Trans2.Remote.Code.Execution",
        "attackid": 45333,
        "logdesc": "Attack blocked",
    }
    base.update(overrides)
    return base


class TestNormalizeFortinet(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_fortinet(_event())
        self.assertEqual(alert["source"], "fortinet")
        self.assertEqual(alert["rule_id"], "45333")
        self.assertEqual(alert["rule_desc"], "MS.SMB.Server.SMBv1.Trans2.Remote.Code.Execution")
        self.assertEqual(alert["rule_level"], 14)
        self.assertEqual(alert["src_ip"], "198.51.100.23")
        self.assertEqual(alert["target"], "10.0.6.40")
        self.assertEqual(alert["src_user"], "n/a")

    def test_level_severity_mapping(self):
        cases = [
            ("emergency", 15), ("alert", 14), ("critical", 13), ("error", 10),
            ("warning", 7), ("notice", 5), ("information", 3), ("debug", 1),
        ]
        for level, expected in cases:
            with self.subTest(level=level):
                alert = normalize_fortinet(_event(level=level))
                self.assertEqual(alert["rule_level"], expected)

    def test_unrecognised_level_defaults_to_zero(self):
        alert = normalize_fortinet(_event(level="urgent"))
        self.assertEqual(alert["rule_level"], 0)

    def test_missing_level(self):
        alert = normalize_fortinet(_event(level=""))
        self.assertEqual(alert["rule_level"], 0)
        self.assertIn("no severity level", alert["severity_detail"])

    def test_rule_id_falls_back_to_logid(self):
        alert = normalize_fortinet(_event(attackid=None))
        self.assertEqual(alert["rule_id"], "0419016384")

    def test_rule_desc_falls_back_to_logdesc(self):
        alert = normalize_fortinet(_event(attack=None))
        self.assertEqual(alert["rule_desc"], "Attack blocked")

    def test_missing_devid_returns_none(self):
        raw = _event()
        del raw["devid"]
        self.assertIsNone(normalize_fortinet(raw))

    def test_missing_logdesc_returns_none(self):
        raw = _event()
        del raw["logdesc"]
        self.assertIsNone(normalize_fortinet(raw))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_fortinet("not a dict"))
        self.assertIsNone(normalize_fortinet(None))


if __name__ == "__main__":
    unittest.main()
