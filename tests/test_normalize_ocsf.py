import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_ocsf
from sift.core import attack


def _finding(**overrides):
    base = {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "severity_id": 4,
        "severity": "High",
        "time": 1783948440000,
        "message": "Multiple failed authentications",
        "finding_info": {
            "uid": "f-1",
            "title": "Possible brute force",
            "analytic": {"uid": "acme-1042", "name": "Auth failure burst"},
        },
        "src_endpoint": {"ip": "185.220.101.34"},
        "device": {"hostname": "vpn-gw-01"},
        "actor": {"user": {"name": "m.rivera"}},
    }
    base.update(overrides)
    return base


class TestNormalizeOcsf(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_ocsf(_finding())
        self.assertEqual(alert["source"], "ocsf")
        self.assertEqual(alert["rule_id"], "acme-1042")
        self.assertEqual(alert["rule_desc"], "Possible brute force")
        self.assertEqual(alert["src_ip"], "185.220.101.34")
        self.assertEqual(alert["src_user"], "m.rivera")
        self.assertEqual(alert["target"], "vpn-gw-01")

    def test_severity_scaling_0_to_6_onto_0_to_15(self):
        self.assertEqual(normalize_ocsf(_finding(severity_id=6))["rule_level"], 15)
        self.assertEqual(normalize_ocsf(_finding(severity_id=4))["rule_level"], 10)
        self.assertEqual(normalize_ocsf(_finding(severity_id=0))["rule_level"], 0)
        self.assertEqual(normalize_ocsf(_finding(severity_id=3))["rule_level"], 8)

    def test_severity_detail_explains_mapping(self):
        alert = normalize_ocsf(_finding(severity_id=5, severity="Critical"))
        self.assertIn("OCSF severity 5 of 6 (Critical)", alert["severity_detail"])

    def test_non_ocsf_payload_returns_none(self):
        self.assertIsNone(normalize_ocsf({"rule": {"id": "1"}, "agent": {}}))
        self.assertIsNone(normalize_ocsf({"class_uid": 2004}))  # no severity_id
        self.assertIsNone(normalize_ocsf("not a dict"))
        self.assertIsNone(normalize_ocsf(None))

    def test_time_epoch_millis_becomes_iso(self):
        alert = normalize_ocsf(_finding())
        self.assertTrue(alert["timestamp"].startswith("2026-07-13T"))

    def test_time_dt_preferred_over_epoch(self):
        alert = normalize_ocsf(_finding(time_dt="2026-07-12T03:14:00Z"))
        self.assertEqual(alert["timestamp"], "2026-07-12T03:14:00Z")

    def test_evidence_fallbacks(self):
        raw = _finding(src_endpoint=None, device=None, actor=None)
        del raw["src_endpoint"], raw["device"], raw["actor"]
        raw["evidences"] = [{
            "src_endpoint": {"ip": "10.9.8.7"},
            "device": {"hostname": "ws-042"},
            "actor": {"user": {"name": "eve"}},
        }]
        alert = normalize_ocsf(raw)
        self.assertEqual(alert["src_ip"], "10.9.8.7")
        self.assertEqual(alert["target"], "ws-042")
        self.assertEqual(alert["src_user"], "eve")

    def test_file_hash_from_hashes_list(self):
        raw = _finding(file={"hashes": [{"algorithm_id": 3, "value": "abc123"}]})
        self.assertEqual(normalize_ocsf(raw)["file_hash"], "abc123")

    def test_rule_id_falls_back_to_finding_uid_then_class_uid(self):
        raw = _finding()
        raw["finding_info"] = {"uid": "f-9"}
        self.assertEqual(normalize_ocsf(raw)["rule_id"], "f-9")
        raw["finding_info"] = {}
        self.assertEqual(normalize_ocsf(raw)["rule_id"], "2004")

    def test_attack_extraction_from_finding_info(self):
        raw = _finding()
        raw["finding_info"]["attacks"] = [
            {"technique": {"uid": "T1110", "name": "Brute Force"}},
            {"technique": {"uid": "T1078", "name": "Valid Accounts"}},
        ]
        tags = attack.map_techniques({"rule_desc": "", "raw": raw})
        self.assertEqual([t["id"] for t in tags], ["T1110", "T1078"])

    def test_attack_extraction_from_top_level_attacks(self):
        raw = _finding(attacks=[{"technique": {"uid": "T1059.001"}}])
        tags = attack.map_techniques({"rule_desc": "", "raw": raw})
        self.assertIn("T1059.001", [t["id"] for t in tags])


if __name__ == "__main__":
    unittest.main()
