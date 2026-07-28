"""
Concurrency tests for record_feedback: the rule-stats tally must stay exact
under simultaneous feedback submissions.

record_feedback does a read-then-write (read the alert's previous verdict/weight,
then adjust the rule's running tally). Two submissions racing on the same alert
must not both count as "first" and double the tally. SQLite serializes them with
BEGIN IMMEDIATE; Postgres (when SIFT_TEST_PG_DSN is set) uses the row-level
FOR UPDATE lock in get_alert_for_feedback. The assertions below are identical on
both backends.
"""
import os
import sys
import tempfile
import threading
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import config
from sift.storage import db


def _insert_alert(rule_id, target="host1", verdict="REVIEW"):
    alert = {
        "source": "wazuh", "rule_id": rule_id, "rule_desc": "test",
        "rule_level": 5, "src_ip": "1.2.3.4", "src_user": "bob",
        "target": target, "file_hash": None, "raw": {},
    }
    return db.insert_alert(alert, 30, verdict, [])


def _run_concurrently(fns):
    """Run each callable in its own thread, released together via a barrier so
    they genuinely contend. Re-raises the first exception any thread hit."""
    barrier = threading.Barrier(len(fns))
    errors = []

    def wrap(fn):
        def inner():
            barrier.wait()
            try:
                fn()
            except Exception as exc:  # noqa: BLE001 — surface any thread failure
                errors.append(exc)
        return inner

    threads = [threading.Thread(target=wrap(fn)) for fn in fns]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    if errors:
        raise errors[0]


class ConcurrencyTestCase(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name
        db.init_db()

    def tearDown(self):
        try:
            os.unlink(self._tmp.name)
        except OSError:
            pass


class TestRecordFeedbackConcurrency(ConcurrencyTestCase):

    def test_distinct_alerts_same_rule_no_lost_updates(self):
        """N alerts sharing one rule, each decided once by a different analyst
        at the same moment: every increment must land."""
        n = 10
        ids = [_insert_alert("RULE_SHARED", target=f"h{i}") for i in range(n)]
        _run_concurrently([
            (lambda aid=aid, i=i: db.record_feedback(aid, "true_positive", actor=f"u{i}"))
            for i, aid in enumerate(ids)
        ])
        stats = db.get_rule_stats("RULE_SHARED")
        self.assertEqual(stats["total"], n)
        self.assertEqual(stats["fp"], 0)

    def test_same_alert_concurrent_decisions_stay_consistent(self):
        """N analysts deciding the SAME alert the same way at once. However the
        writes interleave, the tally must reflect one decision, not N — this is
        the read-then-write race the writer lock exists to prevent."""
        aid = _insert_alert("RULE_ONE")
        n = 10
        _run_concurrently([
            (lambda i=i: db.record_feedback(aid, "true_positive", actor=f"u{i}"))
            for i in range(n)
        ])
        stats = db.get_rule_stats("RULE_ONE")
        self.assertEqual(stats["total"], 1)
        self.assertEqual(stats["fp"], 0)


if __name__ == "__main__":
    unittest.main()
