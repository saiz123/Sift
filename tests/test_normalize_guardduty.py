import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_guardduty


def _finding(**overrides):
    base = {
        "type": "UnauthorizedAccess:EC2/SSHBruteForce",
        "title": "SSH brute force attempts against i-0abc123",
        "description": "An EC2 instance had multiple failed SSH logins",
        "severity": 5.0,
        "accountId": "111122223333",
        "updatedAt": "2026-07-13T03:14:00Z",
        "createdAt": "2026-07-12T20:00:00Z",
        "resource": {
            "instanceDetails": {"instanceId": "i-0abc123"},
            "accessKeyDetails": {"userName": "svc-deploy"},
        },
        "service": {
            "action": {
                "networkConnectionAction": {
                    "remoteIpDetails": {"ipAddressV4": "185.220.101.34"},
                }
            }
        },
    }
    base.update(overrides)
    return base


class TestNormalizeGuardduty(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_guardduty(_finding())
        self.assertEqual(alert["source"], "guardduty")
        self.assertEqual(alert["rule_id"], "UnauthorizedAccess:EC2/SSHBruteForce")
        self.assertEqual(alert["rule_desc"], "SSH brute force attempts against i-0abc123")
        self.assertEqual(alert["src_ip"], "185.220.101.34")
        self.assertEqual(alert["src_user"], "svc-deploy")
        self.assertEqual(alert["target"], "i-0abc123")
        self.assertIsNone(alert["file_hash"])

    def test_severity_scaling_0_1_to_8_9_onto_0_to_15(self):
        self.assertEqual(normalize_guardduty(_finding(severity=8.9))["rule_level"], 15)
        self.assertEqual(normalize_guardduty(_finding(severity=0.0))["rule_level"], 0)
        self.assertEqual(normalize_guardduty(_finding(severity=4.45))["rule_level"], 8)

    def test_timestamp_prefers_updated_over_created(self):
        alert = normalize_guardduty(_finding())
        self.assertEqual(alert["timestamp"], "2026-07-13T03:14:00Z")

    def test_timestamp_falls_back_to_created(self):
        raw = _finding()
        del raw["updatedAt"]
        self.assertEqual(normalize_guardduty(raw)["timestamp"], "2026-07-12T20:00:00Z")

    def test_target_falls_back_to_account_id(self):
        raw = _finding(resource={})
        self.assertEqual(normalize_guardduty(raw)["target"], "111122223333")

    def test_remote_ip_from_port_probe_details(self):
        raw = _finding(service={
            "action": {
                "portProbeAction": {
                    "portProbeDetails": [
                        {"remoteIpDetails": {"ipAddressV4": "9.9.9.9"}},
                    ]
                }
            }
        })
        self.assertEqual(normalize_guardduty(raw)["src_ip"], "9.9.9.9")

    def test_remote_ip_missing_returns_none(self):
        raw = _finding(service={})
        self.assertIsNone(normalize_guardduty(raw)["src_ip"])

    def test_missing_type_or_severity_returns_none(self):
        raw = _finding()
        del raw["type"]
        self.assertIsNone(normalize_guardduty(raw))

        raw2 = _finding()
        del raw2["severity"]
        self.assertIsNone(normalize_guardduty(raw2))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_guardduty("not a dict"))
        self.assertIsNone(normalize_guardduty(None))


if __name__ == "__main__":
    unittest.main()
