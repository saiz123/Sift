import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_m365
from sift.core import attack


def _alert(**overrides):
    base = {
        "azureTenantId": "tenant-1",
        "category": "CredentialAccess",
        "title": "Multiple failed sign-ins",
        "description": "Password spray suspected",
        "severity": "high",
        "eventDateTime": "2026-07-13T03:14:00Z",
        "createdDateTime": "2026-07-12T20:00:00Z",
        "hostStates": [{"fqdn": "vpn-gw-01.corp.local", "netBiosName": "VPN-GW-01",
                         "publicIpAddress": "203.0.113.5", "privateIpAddress": "10.0.0.9"}],
        "userStates": [{"userPrincipalName": "m.rivera@corp.local", "accountName": "m.rivera",
                         "logonIp": "185.220.101.34"}],
        "networkConnections": [{"sourceAddress": "185.220.101.34"}],
        "fileStates": [{"fileHash": {"hashValue": "abc123"}}],
    }
    base.update(overrides)
    return base


class TestNormalizeM365(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_m365(_alert())
        self.assertEqual(alert["source"], "m365")
        self.assertEqual(alert["rule_id"], "CredentialAccess")
        self.assertEqual(alert["rule_desc"], "Multiple failed sign-ins")
        self.assertEqual(alert["src_ip"], "185.220.101.34")
        self.assertEqual(alert["src_user"], "m.rivera@corp.local")
        self.assertEqual(alert["target"], "vpn-gw-01.corp.local")
        self.assertEqual(alert["file_hash"], "abc123")

    def test_severity_label_mapping(self):
        for label, expected in (
            ("informational", 2), ("low", 5), ("medium", 9), ("high", 13),
        ):
            alert = normalize_m365(_alert(severity=label))
            self.assertEqual(alert["rule_level"], expected)

    def test_unrecognised_severity_defaults_to_zero(self):
        alert = normalize_m365(_alert(severity="critical"))
        self.assertEqual(alert["rule_level"], 0)
        self.assertIn("no recognised severity", alert["severity_detail"])

    def test_src_ip_fallback_chain(self):
        raw = _alert(networkConnections=[])
        self.assertEqual(normalize_m365(raw)["src_ip"], "185.220.101.34")  # logonIp

        raw2 = _alert(networkConnections=[], userStates=[{}])
        self.assertEqual(normalize_m365(raw2)["src_ip"], "203.0.113.5")  # publicIpAddress

        raw3 = _alert(networkConnections=[], userStates=[{}],
                       hostStates=[{"privateIpAddress": "10.0.0.9"}])
        self.assertEqual(normalize_m365(raw3)["src_ip"], "10.0.0.9")

    def test_target_falls_back_to_netbios_name(self):
        raw = _alert(hostStates=[{"netBiosName": "VPN-GW-01"}])
        self.assertEqual(normalize_m365(raw)["target"], "VPN-GW-01")

    def test_timestamp_prefers_event_over_created(self):
        alert = normalize_m365(_alert())
        self.assertEqual(alert["timestamp"], "2026-07-13T03:14:00Z")

    def test_recognised_by_vendor_information_too(self):
        raw = _alert()
        del raw["azureTenantId"]
        raw["vendorInformation"] = {"provider": "Microsoft"}
        self.assertIsNotNone(normalize_m365(raw))

    def test_missing_both_markers_returns_none(self):
        raw = _alert()
        del raw["azureTenantId"]
        self.assertIsNone(normalize_m365(raw))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_m365("not a dict"))
        self.assertIsNone(normalize_m365(None))

    def test_missing_states_default_empty_and_dont_crash(self):
        raw = _alert(hostStates=[], userStates=[], networkConnections=[], fileStates=[])
        alert = normalize_m365(raw)
        self.assertIsNone(alert["src_ip"])
        self.assertIsNone(alert["target"])
        self.assertIsNone(alert["file_hash"])

    def test_attack_native_technique_extraction(self):
        raw = _alert(mitreTechniques=["T1110"])
        tags = attack.map_techniques({"rule_desc": "", "raw": raw})
        self.assertIn("T1110", [t["id"] for t in tags])


if __name__ == "__main__":
    unittest.main()
