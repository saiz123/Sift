import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core.normalize import normalize_osquery


def _result(**overrides):
    base = {
        "name": "pack/incident-response/process_events",
        "action": "added",
        "hostIdentifier": "ws-042",
        "unixTime": 1783958400,
        "columns": {
            "username": "m.rivera",
            "remote_address": "185.220.101.34",
            "sha256": "abc123",
        },
    }
    base.update(overrides)
    return base


class TestNormalizeOsquery(unittest.TestCase):

    def test_basic_fields(self):
        alert = normalize_osquery(_result())
        self.assertEqual(alert["source"], "osquery")
        self.assertEqual(alert["rule_id"], "pack/incident-response/process_events")
        self.assertEqual(alert["rule_desc"], "added: pack/incident-response/process_events")
        self.assertEqual(alert["src_ip"], "185.220.101.34")
        self.assertEqual(alert["src_user"], "m.rivera")
        self.assertEqual(alert["target"], "ws-042")
        self.assertEqual(alert["file_hash"], "abc123")

    def test_severity_from_query_name_keyword(self):
        self.assertEqual(normalize_osquery(_result(name="process_events"))["rule_level"], 10)
        self.assertEqual(normalize_osquery(_result(name="rootkit_check"))["rule_level"], 12)
        self.assertEqual(normalize_osquery(_result(name="cron_jobs"))["rule_level"], 6)

    def test_multiple_keywords_take_the_max(self):
        # "hidden" (11) and "process" (10) both match -> max is 11.
        alert = normalize_osquery(_result(name="hidden_process_check"))
        self.assertEqual(alert["rule_level"], 11)

    def test_no_matching_keyword_defaults_to_zero(self):
        alert = normalize_osquery(_result(name="disk_usage_stats"))
        self.assertEqual(alert["rule_level"], 0)

    def test_target_falls_back_to_hostname(self):
        raw = _result(hostIdentifier=None, hostname="fallback-host")
        self.assertEqual(normalize_osquery(raw)["target"], "fallback-host")

    def test_src_ip_field_fallback_chain(self):
        raw = _result(columns={"remote_ip": "9.9.9.9"})
        self.assertEqual(normalize_osquery(raw)["src_ip"], "9.9.9.9")
        raw2 = _result(columns={"address": "8.8.8.8"})
        self.assertEqual(normalize_osquery(raw2)["src_ip"], "8.8.8.8")

    def test_file_hash_falls_back_to_md5(self):
        raw = _result(columns={"md5": "m1"})
        self.assertEqual(normalize_osquery(raw)["file_hash"], "m1")

    def test_unix_time_becomes_iso(self):
        alert = normalize_osquery(_result())
        self.assertTrue(alert["timestamp"].startswith("2026-"))
        self.assertTrue(alert["timestamp"].endswith("Z"))

    def test_missing_unix_time_leaves_timestamp_none(self):
        raw = _result()
        del raw["unixTime"]
        self.assertIsNone(normalize_osquery(raw)["timestamp"])

    def test_default_action_is_added_when_missing(self):
        raw = _result()
        del raw["action"]
        alert = normalize_osquery(raw)
        self.assertIn("action=added", alert["severity_detail"])

    def test_missing_markers_returns_none(self):
        raw = _result()
        del raw["name"]
        self.assertIsNone(normalize_osquery(raw))

        raw2 = _result()
        del raw2["columns"]
        self.assertIsNone(normalize_osquery(raw2))

    def test_non_dict_payload_returns_none(self):
        self.assertIsNone(normalize_osquery("not a dict"))
        self.assertIsNone(normalize_osquery(None))


if __name__ == "__main__":
    unittest.main()
