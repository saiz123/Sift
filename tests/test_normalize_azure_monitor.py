import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_azure_monitor


def _event(severity="Sev1", **essentials_overrides):
    essentials = {
        "alertId": "/subscriptions/xxxx/alerts/8c7e1a2b",
        "alertRule": "Suspicious sign-in activity detected",
        "severity": severity,
        "monitoringService": "Log Alerts V2",
        "alertTargetIDs": ["/subscriptions/xxxx/resourcegroups/prod-rg/vm/web01"],
        "firedDateTime": "2026-07-28T09:15:00.000Z",
    }
    essentials.update(essentials_overrides)
    return {
        "schemaId": "azureMonitorCommonAlertSchema",
        "data": {
            "essentials": essentials,
            "alertContext": {"description": "context detail"},
        },
    }


class TestNormalizeAzureMonitor(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_azure_monitor(_event())
        self.assertEqual(alert["source"], "azure_monitor")
        self.assertEqual(alert["rule_id"], "/subscriptions/xxxx/alerts/8c7e1a2b")
        self.assertEqual(alert["rule_desc"], "Suspicious sign-in activity detected")
        self.assertEqual(alert["rule_level"], 12)
        self.assertEqual(alert["target"], "/subscriptions/xxxx/resourcegroups/prod-rg/vm/web01")
        self.assertIsNone(alert["src_ip"])
        self.assertIsNone(alert["src_user"])
        self.assertIsNone(alert["file_hash"])

    def test_severity_mapping(self):
        cases = [("Sev0", 15), ("Sev1", 12), ("Sev2", 8), ("Sev3", 4), ("Sev4", 1)]
        for severity, expected_level in cases:
            with self.subTest(severity=severity):
                alert = normalize_azure_monitor(_event(severity=severity))
                self.assertEqual(alert["rule_level"], expected_level)

    def test_severity_is_case_insensitive(self):
        alert = normalize_azure_monitor(_event(severity="sev0"))
        self.assertEqual(alert["rule_level"], 15)

    def test_unrecognised_severity_defaults_to_zero(self):
        alert = normalize_azure_monitor(_event(severity="Critical"))
        self.assertEqual(alert["rule_level"], 0)

    def test_missing_severity(self):
        alert = normalize_azure_monitor(_event(severity=""))
        self.assertEqual(alert["rule_level"], 0)
        self.assertIn("no severity", alert["severity_detail"])

    def test_rule_desc_falls_back_to_alert_context_description(self):
        raw = _event()
        raw["data"]["essentials"]["alertRule"] = None
        alert = normalize_azure_monitor(raw)
        self.assertEqual(alert["rule_desc"], "context detail")

    def test_no_targets_leaves_target_none(self):
        alert = normalize_azure_monitor(_event(alertTargetIDs=[]))
        self.assertIsNone(alert["target"])

    def test_missing_common_schema_marker_returns_none(self):
        raw = _event()
        del raw["schemaId"]
        self.assertIsNone(normalize_azure_monitor(raw))

    def test_other_schema_id_returns_none(self):
        raw = _event()
        raw["schemaId"] = "someOtherSchema"
        self.assertIsNone(normalize_azure_monitor(raw))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_azure_monitor("not a dict"))
        self.assertIsNone(normalize_azure_monitor(None))


if __name__ == "__main__":
    unittest.main()
