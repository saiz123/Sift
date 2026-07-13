import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift.core import evaluate as ev


def _fake_pipeline(verdict_by_rule):
    """normalize/score/insert stand-ins driven by a rule_id -> verdict map."""
    inserted = []

    def normalize(raw):
        if "rule_id" not in raw:
            return None
        return {"rule_id": raw["rule_id"], "rule_desc": raw.get("desc"), "source": "test"}

    def score(alert):
        verdict = verdict_by_rule[alert["rule_id"]]
        score = {"ESCALATE": 80, "REVIEW": 40, "JUNK": 5}[verdict]
        return score, verdict, []

    def insert(alert, score, verdict, receipt):
        inserted.append(alert["rule_id"])

    return normalize, score, insert, inserted


class TestEvaluate(unittest.TestCase):

    def test_confusion_math_at_both_operating_points(self):
        normalize, score, insert, _ = _fake_pipeline({
            "m1": "ESCALATE",   # malicious, caught strictly
            "m2": "REVIEW",     # malicious, caught only at triage
            "m3": "JUNK",       # malicious, silent miss
            "b1": "JUNK",       # benign, correctly closed
            "b2": "REVIEW",     # benign, triage noise
            "b3": "ESCALATE",   # benign, false escalation
        })
        rows = [
            {"raw": {"rule_id": r}, "label": "malicious" if r.startswith("m") else "benign"}
            for r in ("m1", "m2", "m3", "b1", "b2", "b3")
        ]
        report = ev.evaluate(rows, normalize, score, insert)

        strict = report["strict"]
        self.assertEqual((strict["tp"], strict["fp"], strict["fn"], strict["tn"]), (1, 1, 2, 2))
        self.assertAlmostEqual(strict["precision"], 0.5)
        self.assertAlmostEqual(strict["recall"], 1 / 3)

        triage = report["triage"]
        self.assertEqual((triage["tp"], triage["fp"], triage["fn"], triage["tn"]), (2, 2, 1, 1))
        self.assertAlmostEqual(triage["f1"], 2 * 0.5 * (2 / 3) / (0.5 + 2 / 3))

        self.assertEqual([r["rule_id"] for r in report["missed_in_junk"]], ["m3"])
        self.assertEqual([r["rule_id"] for r in report["benign_escalated"]], ["b3"])

    def test_alerts_are_inserted_in_order_for_stream_signals(self):
        normalize, score, insert, inserted = _fake_pipeline({"a": "JUNK", "b": "JUNK"})
        rows = [
            {"raw": {"rule_id": "a"}, "label": "benign"},
            {"raw": {"rule_id": "b"}, "label": "benign"},
        ]
        ev.evaluate(rows, normalize, score, insert)
        self.assertEqual(inserted, ["a", "b"])

    def test_unknown_label_is_loud(self):
        normalize, score, insert, _ = _fake_pipeline({})
        with self.assertRaises(ValueError) as ctx:
            ev.evaluate([{"raw": {"rule_id": "x"}, "label": "sus"}], normalize, score, insert)
        self.assertIn("line 1", str(ctx.exception))

    def test_missing_raw_is_loud(self):
        normalize, score, insert, _ = _fake_pipeline({})
        with self.assertRaises(ValueError):
            ev.evaluate([{"label": "benign"}], normalize, score, insert)

    def test_unmatched_alert_is_counted_as_skipped(self):
        normalize, score, insert, _ = _fake_pipeline({"a": "JUNK"})
        rows = [
            {"raw": {"not_an_alert": True}, "label": "benign"},
            {"raw": {"rule_id": "a"}, "label": "benign"},
        ]
        report = ev.evaluate(rows, normalize, score, insert)
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["total"], 1)

    def test_label_synonyms_accepted(self):
        normalize, score, insert, _ = _fake_pipeline({"a": "ESCALATE", "b": "JUNK"})
        rows = [
            {"raw": {"rule_id": "a"}, "label": "TRUE_POSITIVE"},
            {"raw": {"rule_id": "b"}, "label": "noise"},
        ]
        report = ev.evaluate(rows, normalize, score, insert)
        self.assertEqual(report["malicious"], 1)
        self.assertEqual(report["benign"], 1)

    def test_empty_dataset(self):
        normalize, score, insert, _ = _fake_pipeline({})
        report = ev.evaluate([], normalize, score, insert)
        self.assertEqual(report["total"], 0)
        self.assertIsNone(report["strict"]["precision"])

    def test_format_report_mentions_silent_misses(self):
        normalize, score, insert, _ = _fake_pipeline({"m": "JUNK"})
        report = ev.evaluate([{"raw": {"rule_id": "m", "desc": "quiet evil"}, "label": "malicious"}],
                             normalize, score, insert)
        text = ev.format_report(report)
        self.assertIn("SILENT MISSES", text)
        self.assertIn("quiet evil", text)


if __name__ == "__main__":
    unittest.main()
