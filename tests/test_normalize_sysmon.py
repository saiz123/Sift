import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_sysmon


def _process_create(**overrides):
    base = {
        "EventID": 1,
        "UtcTime": "2026-07-28 10:15:22.123",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": "powershell.exe -nop -w hidden -enc SQBFAFgA",
        "User": "CORP\\j.doe",
        "Hashes": "MD5=E9DE7B9D,SHA256=3F786850",
        "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        "ParentCommandLine": "\"WINWORD.EXE\" /n \"invoice.docm\"",
        "Computer": "ws-1042.corp.local",
    }
    base.update(overrides)
    return base


class TestNormalizeSysmon(unittest.TestCase):

    def test_basic_fields_process_create(self):
        alert = normalize_sysmon(_process_create())
        self.assertEqual(alert["source"], "sysmon")
        self.assertEqual(alert["rule_id"], "1")
        self.assertIn("ProcessCreate", alert["rule_desc"])
        self.assertIn("powershell.exe", alert["rule_desc"])
        self.assertEqual(alert["rule_level"], 4)
        self.assertEqual(alert["src_user"], "CORP\\j.doe")
        self.assertEqual(alert["target"], "ws-1042.corp.local")
        self.assertIsNone(alert["src_ip"])

    def test_populates_command_line_and_parent_process(self):
        alert = normalize_sysmon(_process_create())
        self.assertEqual(alert["command_line"], "powershell.exe -nop -w hidden -enc SQBFAFgA")
        self.assertEqual(
            alert["parent_process"],
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        )
        self.assertEqual(
            alert["image"],
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        )
        self.assertIsNone(alert["dns_query"])

    def test_event_id_severity_mapping(self):
        cases = [(1, 4), (3, 4), (7, 3), (8, 12), (10, 10), (11, 3), (22, 4), (25, 12)]
        for event_id, expected_level in cases:
            with self.subTest(event_id=event_id):
                alert = normalize_sysmon(_process_create(EventID=event_id))
                self.assertEqual(alert["rule_level"], expected_level)

    def test_unmapped_event_id_defaults_to_level_5(self):
        alert = normalize_sysmon(_process_create(EventID=99))
        self.assertEqual(alert["rule_level"], 5)

    def test_dns_query_event_populates_dns_query_field(self):
        alert = normalize_sysmon(_process_create(
            EventID=22, QueryName="a1b2c3d4e5f6.evil-tunnel.example.com",
        ))
        self.assertEqual(alert["dns_query"], "a1b2c3d4e5f6.evil-tunnel.example.com")

    def test_dns_query_field_none_for_non_dns_events(self):
        alert = normalize_sysmon(_process_create(EventID=1, QueryName="should-be-ignored"))
        self.assertIsNone(alert["dns_query"])

    def test_nested_event_eventdata_shape(self):
        nested = {"Event": {"EventData": _process_create()}}
        alert = normalize_sysmon(nested)
        self.assertEqual(alert["source"], "sysmon")
        self.assertEqual(alert["rule_id"], "1")
        self.assertEqual(alert["target"], "ws-1042.corp.local")

    def test_missing_event_id_returns_none(self):
        raw = _process_create()
        del raw["EventID"]
        self.assertIsNone(normalize_sysmon(raw))

    def test_missing_image_and_no_nested_eventdata_returns_none(self):
        self.assertIsNone(normalize_sysmon({"EventID": 1}))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_sysmon("not a dict"))
        self.assertIsNone(normalize_sysmon(None))


if __name__ == "__main__":
    unittest.main()
