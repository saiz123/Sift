import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_crowdstrike


def _event(**overrides):
    base = {
        "EventType": "DetectionSummaryEvent",
        "DetectId": "ldt:abc:123",
        "SeverityName": "high",
        "DetectDescription": "Malicious PowerShell command line detected",
        "Technique": "Command and Scripting Interpreter",
        "Tactic": "Execution",
        "FileName": "evil.ps1",
        "CommandLine": "powershell -enc ...",
        "RemoteAddress": "185.220.101.34",
        "LocalAddress": "10.0.0.5",
        "UserName": "m.rivera",
        "ComputerName": "ws-042",
        "SHA256String": "abc123",
        "MD5String": "m1",
        "ProcessStartTime": 1783958400,
    }
    base.update(overrides)
    return base


class TestNormalizeCrowdstrike(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_crowdstrike(_event())
        self.assertEqual(alert["source"], "crowdstrike")
        self.assertEqual(alert["rule_id"], "ldt:abc:123")
        self.assertEqual(alert["rule_desc"], "Malicious PowerShell command line detected")
        self.assertEqual(alert["src_ip"], "185.220.101.34")
        self.assertEqual(alert["src_user"], "m.rivera")
        self.assertEqual(alert["target"], "ws-042")
        self.assertEqual(alert["file_hash"], "abc123")

    def test_severity_name_mapping(self):
        for label, expected in (
            ("critical", 15), ("high", 12), ("medium", 8), ("low", 4), ("informational", 1),
        ):
            alert = normalize_crowdstrike(_event(SeverityName=label))
            self.assertEqual(alert["rule_level"], expected)

    def test_unrecognised_severity_defaults_to_zero(self):
        alert = normalize_crowdstrike(_event(SeverityName="extreme"))
        self.assertEqual(alert["rule_level"], 0)

    def test_missing_severity_name(self):
        raw = _event()
        del raw["SeverityName"]
        alert = normalize_crowdstrike(raw)
        self.assertEqual(alert["rule_level"], 0)
        self.assertIn("no severity", alert["severity_detail"])

    def test_desc_falls_back_to_technique_and_filename(self):
        raw = _event(DetectDescription=None)
        alert = normalize_crowdstrike(raw)
        self.assertEqual(alert["rule_desc"], "Command and Scripting Interpreter: evil.ps1")

    def test_desc_falls_back_to_command_line(self):
        raw = _event(DetectDescription=None, Technique=None, Tactic=None)
        alert = normalize_crowdstrike(raw)
        self.assertEqual(alert["rule_desc"], "powershell -enc ...")

    def test_rule_id_falls_back_to_scenario(self):
        raw = _event(DetectId=None, Scenario="ransomware")
        self.assertEqual(normalize_crowdstrike(raw)["rule_id"], "ransomware")

    def test_src_ip_falls_back_to_local_address(self):
        raw = _event(RemoteAddress=None)
        self.assertEqual(normalize_crowdstrike(raw)["src_ip"], "10.0.0.5")

    def test_file_hash_falls_back_to_md5(self):
        raw = _event(SHA256String=None)
        self.assertEqual(normalize_crowdstrike(raw)["file_hash"], "m1")

    def test_process_start_time_becomes_iso(self):
        alert = normalize_crowdstrike(_event())
        self.assertTrue(alert["timestamp"].endswith("Z"))
        self.assertTrue(alert["timestamp"].startswith("2026-"))

    def test_wrapped_in_event_key(self):
        raw = {"event": _event()}
        alert = normalize_crowdstrike(raw)
        self.assertEqual(alert["source"], "crowdstrike")
        self.assertEqual(alert["rule_id"], "ldt:abc:123")

    def test_non_detection_event_returns_none(self):
        self.assertIsNone(normalize_crowdstrike(_event(EventType="AuthActivityAuditEvent")))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_crowdstrike("not a dict"))
        self.assertIsNone(normalize_crowdstrike(None))


if __name__ == "__main__":
    unittest.main()
