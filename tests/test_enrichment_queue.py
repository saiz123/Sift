"""
Tests for the durable enrichment queue (sift/core/enrichment.py + the
pending_enrichments table). enrich_and_rescore itself is stubbed so these run
hermetically (no network) and can assert on the reconstruct → rescore hand-off,
restart recovery, and retry/backoff behavior.
"""
import datetime as dt
import os
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import config
from sift.storage import db
from sift.core import enrichment, scorer
from sift.core.normalize import normalize_wazuh


def _wazuh_raw(rule_id="92052", target="dc01", src_ip="45.1.2.3", level=12):
    return {
        "rule": {"id": rule_id, "level": level, "description": "Credential dumping"},
        "agent": {"name": target},
        "data": {"srcip": src_ip, "srcuser": "bob"},
        "timestamp": "2026-07-20T03:14:07Z",
    }


class EnrichmentQueueTestCase(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        config.DB_PATH = self._tmp.name
        db.init_db()

    def tearDown(self):
        os.unlink(self._tmp.name)

    def _ingest(self, **kw):
        alert = normalize_wazuh(_wazuh_raw(**kw))
        score, verdict, receipt = scorer.score_alert(alert)
        alert_id = db.insert_alert(alert, score, verdict, receipt)
        return alert_id, verdict


class TestEnqueueDrain(EnrichmentQueueTestCase):

    def test_enqueue_then_drain_calls_rescore_and_clears(self):
        alert_id, verdict = self._ingest()
        db.enqueue_enrichment(alert_id, verdict)
        self.assertEqual(db.count_pending_enrichments(), 1)

        with mock.patch.object(scorer, "enrich_and_rescore") as fake:
            drained = enrichment.drain_pending()

        self.assertEqual(drained, 1)
        fake.assert_called_once()
        self.assertEqual(db.count_pending_enrichments(), 0)

    def test_reconstructed_alert_preserves_fields_including_timestamp(self):
        alert_id, verdict = self._ingest(src_ip="9.9.9.9", target="host7")
        db.enqueue_enrichment(alert_id, verdict)

        captured = {}

        def _capture(aid, alert, initial_verdict):
            captured["aid"] = aid
            captured["alert"] = alert
            captured["initial_verdict"] = initial_verdict

        with mock.patch.object(scorer, "enrich_and_rescore", side_effect=_capture):
            enrichment.drain_pending()

        self.assertEqual(captured["aid"], alert_id)
        self.assertEqual(captured["initial_verdict"], verdict)
        alert = captured["alert"]
        self.assertEqual(alert["src_ip"], "9.9.9.9")
        self.assertEqual(alert["target"], "host7")
        # timestamp is not a stored column — reconstruction re-normalizes raw,
        # so the source timestamp (and thus off-hours scoring) survives a restart.
        self.assertEqual(alert["timestamp"], "2026-07-20T03:14:07Z")

    def test_restart_recovery_drains_leftover_row(self):
        # Simulate a crash: row enqueued, worker never ran.
        alert_id, verdict = self._ingest()
        db.enqueue_enrichment(alert_id, verdict)

        # A fresh drain (as on the next startup) must pick it up.
        with mock.patch.object(scorer, "enrich_and_rescore") as fake:
            enrichment.drain_pending()

        fake.assert_called_once()
        self.assertEqual(db.count_pending_enrichments(), 0)

    def test_enqueue_is_idempotent_and_resets_attempts(self):
        alert_id, verdict = self._ingest()
        db.enqueue_enrichment(alert_id, verdict)
        db.reschedule_enrichment(alert_id, "2099-01-01T00:00:00")  # attempts -> 1, far future
        rows = db.claim_due_enrichments(10, now="2100-01-01T00:00:00")
        self.assertEqual(rows[0]["attempts"], 1)

        db.enqueue_enrichment(alert_id, verdict)  # re-enqueue resets
        due_now = db.claim_due_enrichments(10)
        self.assertEqual(len(due_now), 1)
        self.assertEqual(due_now[0]["attempts"], 0)


class TestRetryAndBackoff(EnrichmentQueueTestCase):

    def test_failure_reschedules_with_bumped_attempts(self):
        alert_id, verdict = self._ingest()
        db.enqueue_enrichment(alert_id, verdict)

        with mock.patch.object(scorer, "enrich_and_rescore", side_effect=RuntimeError("boom")):
            enrichment.drain_pending()

        # Row survives, attempt bumped, and it's deferred (not due right now).
        self.assertEqual(db.count_pending_enrichments(), 1)
        self.assertEqual(len(db.claim_due_enrichments(10)), 0)  # backed off, not due
        future = db.claim_due_enrichments(10, now="2100-01-01T00:00:00")
        self.assertEqual(future[0]["attempts"], 1)

    def test_retry_eventually_succeeds(self):
        alert_id, verdict = self._ingest()
        db.enqueue_enrichment(alert_id, verdict)

        with mock.patch.object(scorer, "enrich_and_rescore", side_effect=RuntimeError("boom")):
            enrichment.drain_pending()
        self.assertEqual(db.count_pending_enrichments(), 1)

        # When its backoff elapses, a successful pass clears it.
        row = db.claim_due_enrichments(10, now="2100-01-01T00:00:00")[0]
        with mock.patch.object(scorer, "enrich_and_rescore") as fake:
            enrichment.process_one(row)
        fake.assert_called_once()
        self.assertEqual(db.count_pending_enrichments(), 0)

    def test_gives_up_after_max_attempts(self):
        alert_id, verdict = self._ingest()
        db.enqueue_enrichment(alert_id, verdict)
        # Drive attempts up to one below the cap.
        for _ in range(enrichment.MAX_ATTEMPTS - 1):
            db.reschedule_enrichment(alert_id, db._now())
        row = db.claim_due_enrichments(10)[0]
        self.assertEqual(row["attempts"], enrichment.MAX_ATTEMPTS - 1)

        with mock.patch.object(scorer, "enrich_and_rescore", side_effect=RuntimeError("boom")):
            resolved = enrichment.process_one(row)

        self.assertFalse(resolved)
        self.assertEqual(db.count_pending_enrichments(), 0)  # dropped, no infinite retry


class TestOrphanRows(EnrichmentQueueTestCase):

    def test_orphaned_row_for_missing_alert_is_dropped(self):
        db.enqueue_enrichment(999999, "REVIEW")  # no such alert
        with mock.patch.object(scorer, "enrich_and_rescore") as fake:
            enrichment.drain_pending()
        fake.assert_not_called()
        self.assertEqual(db.count_pending_enrichments(), 0)


class TestWorkerLifecycle(EnrichmentQueueTestCase):

    def test_worker_thread_drains_then_stops(self):
        alert_id, verdict = self._ingest()
        db.enqueue_enrichment(alert_id, verdict)

        with mock.patch.object(scorer, "enrich_and_rescore") as fake:
            thread, stop = enrichment.start_worker(poll_interval=0.02)
            # Give the worker a few passes to drain the row.
            deadline = dt.datetime.now() + dt.timedelta(seconds=3)
            while db.count_pending_enrichments() and dt.datetime.now() < deadline:
                pass
            stop.set()
            thread.join(timeout=2)

        self.assertFalse(thread.is_alive())
        self.assertEqual(db.count_pending_enrichments(), 0)
        fake.assert_called()


if __name__ == "__main__":
    unittest.main()
