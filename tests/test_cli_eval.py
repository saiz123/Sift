import argparse
import json
import os
import sys
import tempfile
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import cli


def _wazuh_row(label, level, rule_id="1"):
    return {
        "label": label,
        "raw": {
            "rule": {"level": level, "id": rule_id, "description": "test rule"},
            "agent": {"name": "host1"},
        },
    }


class CmdEvalGateTestCase(unittest.TestCase):
    """A controlled 3-row dataset with a known triage recall of exactly 0.5:
    one ESCALATE-scoring malicious alert (caught), one JUNK-scoring malicious
    alert (a silent miss), one JUNK-scoring benign alert (correctly ignored).
    """

    def setUp(self):
        rows = [
            _wazuh_row("malicious", level=15, rule_id="caught"),   # score ~60 -> ESCALATE
            _wazuh_row("malicious", level=1, rule_id="missed"),    # score ~4  -> JUNK
            _wazuh_row("benign", level=1, rule_id="quiet"),        # score ~4  -> JUNK
        ]
        self._tmp = tempfile.NamedTemporaryFile(
            suffix=".jsonl", mode="w", delete=False, encoding="utf-8"
        )
        for row in rows:
            self._tmp.write(json.dumps(row) + "\n")
        self._tmp.close()

    def tearDown(self):
        os.unlink(self._tmp.name)

    def _args(self, **kw):
        base = {"file": self._tmp.name, "json": True, "summary_only": True,
                "min_triage_recall": None}
        base.update(kw)
        return argparse.Namespace(**base)


class TestEvalGate(CmdEvalGateTestCase):

    def test_no_threshold_never_exits(self):
        cli.cmd_eval(self._args())  # min_triage_recall=None -> no SystemExit

    def test_threshold_below_actual_recall_passes(self):
        cli.cmd_eval(self._args(min_triage_recall=0.4))  # 0.4 <= 0.5 actual

    def test_threshold_above_actual_recall_fails(self):
        with self.assertRaises(SystemExit) as ctx:
            cli.cmd_eval(self._args(min_triage_recall=0.6))  # 0.6 > 0.5 actual
        self.assertEqual(ctx.exception.code, 1)

    def test_threshold_equal_to_actual_recall_passes(self):
        cli.cmd_eval(self._args(min_triage_recall=0.5))  # boundary: not below


if __name__ == "__main__":
    unittest.main()
