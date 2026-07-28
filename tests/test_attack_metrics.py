import json
import os
import sys
import tempfile
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core import attack


class TestAttackTagging(unittest.TestCase):

    def _alert(self, **kw):
        base = {"rule_id": "R1", "rule_desc": "", "raw": {}}
        base.update(kw)
        return base

    def test_wazuh_native_mitre_ids(self):
        alert = self._alert(raw={"rule": {"mitre": {"id": ["T1110", "T1003"]}}})
        tags = attack.map_techniques(alert)
        self.assertEqual([t["id"] for t in tags], ["T1110", "T1003"])
        self.assertEqual(tags[0]["name"], "Brute Force")

    def test_ecs_native_technique_scalar_and_list(self):
        alert = self._alert(raw={"threat": {"technique": {"id": "T1059.001"}}})
        self.assertEqual(attack.map_techniques(alert)[0]["id"], "T1059.001")
        alert = self._alert(raw={"threat": [{"technique": {"id": ["T1566"]}}]})
        self.assertEqual(attack.map_techniques(alert)[0]["id"], "T1566")

    def test_m365_mitre_techniques(self):
        alert = self._alert(raw={"mitreTechniques": ["T1078"]})
        self.assertEqual(attack.map_techniques(alert)[0]["id"], "T1078")

    def test_keyword_fallback_from_description(self):
        alert = self._alert(rule_desc="sshd: brute force trying to get access")
        ids = {t["id"] for t in attack.map_techniques(alert)}
        self.assertIn("T1110", ids)
        self.assertIn("T1021.004", ids)

    def test_rule_map_from_config(self):
        import config
        config.ATTACK_RULE_MAP = {"R9": ["T1486"]}
        try:
            alert = self._alert(rule_id="R9")
            self.assertEqual(attack.map_techniques(alert)[0]["id"], "T1486")
        finally:
            config.ATTACK_RULE_MAP = {}

    def test_dedup_and_invalid_ids_dropped(self):
        alert = self._alert(
            rule_desc="brute force",
            raw={"rule": {"mitre": {"id": ["T1110", "t1110", "nonsense", "T99"]}}},
        )
        tags = attack.map_techniques(alert)
        self.assertEqual([t["id"] for t in tags], ["T1110"])

    def test_no_signals_returns_empty(self):
        self.assertEqual(attack.map_techniques(self._alert()), [])

    def test_disabled_via_config(self):
        import config
        config.ENABLE_ATTACK_TAGGING = False
        try:
            alert = self._alert(rule_desc="brute force")
            self.assertEqual(attack.map_techniques(alert), [])
        finally:
            config.ENABLE_ATTACK_TAGGING = True

    def test_unknown_but_valid_id_kept_without_name(self):
        alert = self._alert(raw={"mitreTechniques": ["T9999"]})
        tags = attack.map_techniques(alert)
        self.assertEqual(tags, [{"id": "T9999", "name": ""}])

    def test_lolbin_keyword_fallback(self):
        cases = [
            ("mshta.exe executed a remote script via mshta", "T1218.005"),
            ("regsvr32 used to bypass application whitelisting", "T1218.010"),
            ("rundll32 invoked with a suspicious DLL path", "T1218.011"),
            ("bitsadmin used to download a payload", "T1197"),
            ("attacker used a bits job to persist", "T1197"),
            ("certutil used to decode a base64 payload", "T1105"),
        ]
        for desc, expected_id in cases:
            with self.subTest(desc=desc):
                alert = self._alert(rule_desc=desc)
                ids = {t["id"] for t in attack.map_techniques(alert)}
                self.assertIn(expected_id, ids)

    def test_dns_tunneling_keyword_fallback(self):
        alert = self._alert(rule_desc="Possible DNS tunneling detected on this host")
        ids = {t["id"] for t in attack.map_techniques(alert)}
        self.assertIn("T1071.004", ids)

    def test_process_injection_variant_keywords(self):
        for desc in ("CreateRemoteThread call observed", "process hollowing detected"):
            with self.subTest(desc=desc):
                alert = self._alert(rule_desc=desc)
                ids = {t["id"] for t in attack.map_techniques(alert)}
                self.assertIn("T1055", ids)

    def test_scanned_keyword_fallback(self):
        # The exact phrasing Zeek's Scan::Address_Scan notice produces —
        # doesn't contain the literal phrase "port scan".
        alert = self._alert(
            rule_desc="192.168.4.129 scanned at least 15 unique hosts on port 445/tcp"
        )
        ids = {t["id"] for t in attack.map_techniques(alert)}
        self.assertIn("T1046", ids)

    def test_google_secops_native_technique_string_label(self):
        alert = self._alert(raw={"detection": [{"ruleLabels": ["T1110"]}]})
        self.assertEqual(attack.map_techniques(alert)[0]["id"], "T1110")

    def test_google_secops_native_technique_key_value_label(self):
        alert = self._alert(raw={
            "detection": [{"ruleLabels": [{"key": "mitre_technique_id", "value": "T1003"}]}]
        })
        self.assertEqual(attack.map_techniques(alert)[0]["id"], "T1003")

    def test_google_secops_unrelated_labels_ignored(self):
        alert = self._alert(raw={
            "detection": [{"ruleLabels": [{"key": "environment", "value": "prod"}]}]
        })
        self.assertEqual(attack.map_techniques(alert), [])


class TestMetricsQueries(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        import config as cfg
        cfg.DB_PATH = self._tmp.name
        from sift.storage import db
        db.init_db()
        self.db = db

    def tearDown(self):
        os.unlink(self._tmp.name)

    def _insert(self, verdict="REVIEW", rule_id="R1", attack_tags=None, rule_desc="test rule"):
        alert = {
            "source": "wazuh", "rule_id": rule_id, "rule_desc": rule_desc,
            "rule_level": 5, "src_ip": "1.2.3.4", "src_user": "bob",
            "target": "host1", "file_hash": None, "raw": {},
            "attack": attack_tags or [],
        }
        return self.db.insert_alert(alert, 30, verdict, [])

    def test_daily_verdict_counts_covers_every_day(self):
        self._insert("ESCALATE")
        self._insert("JUNK")
        daily = self.db.daily_verdict_counts(days=7)
        self.assertEqual(len(daily), 7)
        today = daily[-1]
        self.assertEqual(today["ESCALATE"], 1)
        self.assertEqual(today["JUNK"], 1)
        self.assertEqual(today["REVIEW"], 0)
        self.assertEqual(sum(d["ESCALATE"] + d["REVIEW"] + d["JUNK"] for d in daily[:-1]), 0)

    def test_metrics_summary(self):
        a1 = self._insert("ESCALATE")
        a2 = self._insert("REVIEW")
        self._insert("JUNK")
        self.db.record_feedback(a1, "true_positive")
        self.db.record_feedback(a2, "false_positive")
        s = self.db.metrics_summary()
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["decided"], 2)
        self.assertEqual(s["fp"], 1)
        self.assertEqual(s["fp_rate"], 0.5)

    def test_metrics_summary_empty_db(self):
        s = self.db.metrics_summary()
        self.assertEqual(s["total"], 0)
        self.assertIsNone(s["fp_rate"])

    def test_noisiest_rules_ranked_by_fp_rate(self):
        for _ in range(2):
            self.db.record_feedback(self._insert(rule_id="mostly_fp"), "false_positive")
        self.db.record_feedback(self._insert(rule_id="mostly_fp"), "true_positive")
        self.db.record_feedback(self._insert(rule_id="all_fp"), "false_positive")
        self.db.record_feedback(self._insert(rule_id="clean"), "true_positive")
        noisy = self.db.noisiest_rules()
        self.assertEqual([r["rule_id"] for r in noisy], ["all_fp", "mostly_fp"])
        self.assertEqual(noisy[1]["total"], 3)
        self.assertEqual(noisy[1]["fp"], 2)
        self.assertEqual(noisy[0]["rule_desc"], "test rule")

    def test_feedback_trend(self):
        self.db.record_feedback(self._insert(), "false_positive")
        self.db.record_feedback(self._insert(), "true_positive")
        trend = self.db.feedback_trend(days=7)
        self.assertEqual(len(trend), 1)
        self.assertEqual(trend[0]["decided"], 2)
        self.assertEqual(trend[0]["fp"], 1)

    def test_top_attack_techniques(self):
        tags = [{"id": "T1110", "name": "Brute Force"}]
        self._insert(attack_tags=tags)
        self._insert(attack_tags=tags)
        self._insert(attack_tags=[{"id": "T1003", "name": "OS Credential Dumping"}])
        top = self.db.top_attack_techniques()
        self.assertEqual(top[0], {"id": "T1110", "name": "Brute Force", "count": 2})
        self.assertEqual(top[1]["id"], "T1003")

    def test_attack_json_round_trips_through_insert(self):
        aid = self._insert(attack_tags=[{"id": "T1110", "name": "Brute Force"}])
        alert = self.db.get_alert(aid)
        self.assertEqual(json.loads(alert["attack_json"]), [{"id": "T1110", "name": "Brute Force"}])


if __name__ == "__main__":
    unittest.main()
