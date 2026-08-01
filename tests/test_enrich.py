import os
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import config
from sift.core import enrich


def _make_db(path):
    config.DB_PATH = path
    from sift.storage import db
    db.init_db()
    return db


class EnrichTestCase(unittest.TestCase):
    """Base: fresh temp SQLite DB per test, and known-clean enrichment config."""

    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self.db = _make_db(self._tmp.name)

        self._orig = {
            "ABUSEIPDB_KEY": config.ABUSEIPDB_KEY,
            "VIRUSTOTAL_KEY": config.VIRUSTOTAL_KEY,
            "ENABLE_THREAT_FEEDS": config.ENABLE_THREAT_FEEDS,
            "THREAT_FEEDS": config.THREAT_FEEDS,
            "LOCAL_BLOCKLIST_PATH": config.LOCAL_BLOCKLIST_PATH,
            "ENRICH_NEGATIVE_CACHE_TTL_HOURS": config.ENRICH_NEGATIVE_CACHE_TTL_HOURS,
            "THREAT_FEED_REFRESH_HOURS": config.THREAT_FEED_REFRESH_HOURS,
        }
        config.ABUSEIPDB_KEY = "test-abuse-key"
        config.VIRUSTOTAL_KEY = "test-vt-key"
        config.ENABLE_THREAT_FEEDS = True
        config.THREAT_FEEDS = {}
        config.LOCAL_BLOCKLIST_PATH = ""

    def tearDown(self):
        os.unlink(self._tmp.name)
        for key, value in self._orig.items():
            setattr(config, key, value)


class TestParseIpList(unittest.TestCase):

    def test_skips_blank_and_comment_lines(self):
        lines = ["# header", "", "1.2.3.4", "   "]
        self.assertEqual(enrich._parse_ip_list(lines), {"1.2.3.4"})

    def test_takes_first_token_before_whitespace_or_comma(self):
        lines = ["5.6.7.8 some extra column", "9.9.9.9,extra,data"]
        self.assertEqual(enrich._parse_ip_list(lines), {"5.6.7.8", "9.9.9.9"})

    def test_skips_invalid_ips(self):
        lines = ["not-an-ip", "1.2.3.4"]
        self.assertEqual(enrich._parse_ip_list(lines), {"1.2.3.4"})

    def test_dedupes(self):
        lines = ["1.2.3.4", "1.2.3.4"]
        self.assertEqual(enrich._parse_ip_list(lines), {"1.2.3.4"})

    def test_accepts_ipv6(self):
        lines = ["2001:db8::1"]
        self.assertEqual(enrich._parse_ip_list(lines), {"2001:db8::1"})


class TestCheckIp(EnrichTestCase):

    def test_no_key_returns_none_without_network_call(self):
        config.ABUSEIPDB_KEY = ""
        with mock.patch("sift.core.enrich._http_get_json") as fake:
            self.assertIsNone(enrich.check_ip("1.2.3.4"))
            fake.assert_not_called()

    def test_no_ip_returns_none(self):
        self.assertIsNone(enrich.check_ip(""))
        self.assertIsNone(enrich.check_ip(None))

    def test_successful_lookup_parses_and_caches(self):
        payload = {"data": {"abuseConfidenceScore": 87, "totalReports": 12}}
        with mock.patch("sift.core.enrich._http_get_json", return_value=payload) as fake:
            result = enrich.check_ip("1.2.3.4")
        self.assertEqual(result, {"abuse_score": 87, "reports": 12})
        self.assertEqual(fake.call_count, 1)

        # Second call is served from cache, no further network call.
        with mock.patch("sift.core.enrich._http_get_json") as fake2:
            result2 = enrich.check_ip("1.2.3.4")
        fake2.assert_not_called()
        self.assertEqual(result2, {"abuse_score": 87, "reports": 12})

    def test_missing_fields_default_to_zero(self):
        with mock.patch("sift.core.enrich._http_get_json", return_value={"data": {}}):
            result = enrich.check_ip("1.2.3.4")
        self.assertEqual(result, {"abuse_score": 0, "reports": 0})

    def test_network_failure_returns_none_and_sets_negative_cache(self):
        with mock.patch("sift.core.enrich._http_get_json", side_effect=OSError("boom")):
            result = enrich.check_ip("1.2.3.4")
        self.assertIsNone(result)

        # Within the negative-cache TTL, a second call skips the network entirely.
        with mock.patch("sift.core.enrich._http_get_json") as fake2:
            result2 = enrich.check_ip("1.2.3.4")
        fake2.assert_not_called()
        self.assertIsNone(result2)

    def test_negative_cache_expires_after_ttl(self):
        import datetime as dt
        from sift.storage import db

        with mock.patch("sift.core.enrich._http_get_json", side_effect=OSError("boom")):
            enrich.check_ip("1.2.3.4")

        # Backdate the negative-cache row past the TTL window instead of
        # racing second-precision timestamp truncation with TTL=0. Uses the
        # active backend (portable SQL) so it works on SQLite and Postgres.
        stale = (
            dt.datetime.now()
            - dt.timedelta(hours=config.ENRICH_NEGATIVE_CACHE_TTL_HOURS + 1)
        ).isoformat(timespec="seconds")
        conn = db.connect()
        try:
            with conn:
                conn.execute(
                    "UPDATE enrich_cache SET cached_at = ? WHERE cache_key = ?",
                    (stale, "neg:ip:1.2.3.4"),
                )
        finally:
            conn.close()

        payload = {"data": {"abuseConfidenceScore": 5, "totalReports": 1}}
        with mock.patch("sift.core.enrich._http_get_json", return_value=payload) as fake:
            result = enrich.check_ip("1.2.3.4")
        fake.assert_called_once()
        self.assertEqual(result, {"abuse_score": 5, "reports": 1})


class TestCheckHash(EnrichTestCase):

    def test_no_key_returns_none_without_network_call(self):
        config.VIRUSTOTAL_KEY = ""
        with mock.patch("sift.core.enrich._http_get_json") as fake:
            self.assertIsNone(enrich.check_hash("deadbeef"))
            fake.assert_not_called()

    def test_no_hash_returns_none(self):
        self.assertIsNone(enrich.check_hash(""))
        self.assertIsNone(enrich.check_hash(None))

    def test_successful_lookup_parses_stats(self):
        payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 40,
                        "suspicious": 2,
                        "harmless": 20,
                        "undetected": 8,
                    }
                }
            }
        }
        with mock.patch("sift.core.enrich._http_get_json", return_value=payload):
            result = enrich.check_hash("deadbeef")
        self.assertEqual(result, {"malicious": 40, "total": 70})

    def test_missing_stats_defaults_to_zero_total(self):
        with mock.patch("sift.core.enrich._http_get_json", return_value={"data": {"attributes": {}}}):
            result = enrich.check_hash("deadbeef")
        self.assertEqual(result, {"malicious": 0, "total": 0})

    def test_network_failure_returns_none_and_sets_negative_cache(self):
        with mock.patch("sift.core.enrich._http_get_json", side_effect=OSError("boom")):
            result = enrich.check_hash("deadbeef")
        self.assertIsNone(result)

        with mock.patch("sift.core.enrich._http_get_json") as fake2:
            result2 = enrich.check_hash("deadbeef")
        fake2.assert_not_called()
        self.assertIsNone(result2)

    def test_cache_is_keyed_per_hash(self):
        payload_a = {"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}}
        payload_b = {"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}}
        with mock.patch("sift.core.enrich._http_get_json", side_effect=[payload_a, payload_b]):
            result_a = enrich.check_hash("hash-a")
            result_b = enrich.check_hash("hash-b")
        self.assertEqual(result_a["malicious"], 1)
        self.assertEqual(result_b["malicious"], 2)


class TestFeedIpSet(EnrichTestCase):

    def test_fetches_and_caches(self):
        with mock.patch("sift.core.enrich._fetch_lines", return_value=["1.2.3.4"]) as fake:
            ips = enrich._feed_ip_set("testfeed", "https://example.invalid/feed")
        self.assertEqual(ips, {"1.2.3.4"})
        fake.assert_called_once()

        with mock.patch("sift.core.enrich._fetch_lines") as fake2:
            ips2 = enrich._feed_ip_set("testfeed", "https://example.invalid/feed")
        fake2.assert_not_called()
        self.assertEqual(ips2, {"1.2.3.4"})

    def test_refetches_after_refresh_window(self):
        config.THREAT_FEED_REFRESH_HOURS = 0
        with mock.patch("sift.core.enrich._fetch_lines", return_value=["1.1.1.1"]):
            enrich._feed_ip_set("testfeed", "https://example.invalid/feed")

        with mock.patch("sift.core.enrich._fetch_lines", return_value=["2.2.2.2"]) as fake:
            ips = enrich._feed_ip_set("testfeed", "https://example.invalid/feed")
        fake.assert_called_once()
        self.assertEqual(ips, {"2.2.2.2"})

    def test_fetch_failure_falls_back_to_last_good_copy(self):
        with mock.patch("sift.core.enrich._fetch_lines", return_value=["1.2.3.4"]):
            enrich._feed_ip_set("testfeed", "https://example.invalid/feed")

        config.THREAT_FEED_REFRESH_HOURS = 0
        with mock.patch("sift.core.enrich._fetch_lines", side_effect=OSError("down")):
            ips = enrich._feed_ip_set("testfeed", "https://example.invalid/feed")
        self.assertEqual(ips, {"1.2.3.4"})

    def test_fetch_failure_with_no_prior_cache_returns_empty_set(self):
        with mock.patch("sift.core.enrich._fetch_lines", side_effect=OSError("down")):
            ips = enrich._feed_ip_set("testfeed", "https://example.invalid/feed")
        self.assertEqual(ips, set())


class TestLocalBlocklistIps(EnrichTestCase):

    def test_no_path_configured_returns_empty_set(self):
        config.LOCAL_BLOCKLIST_PATH = ""
        self.assertEqual(enrich.local_blocklist_ips(), set())

    def test_missing_file_returns_empty_set(self):
        config.LOCAL_BLOCKLIST_PATH = "/nonexistent/path/blocklist.txt"
        self.assertEqual(enrich.local_blocklist_ips(), set())

    def test_reads_ips_from_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as fh:
            fh.write("# comment\n1.2.3.4\n5.6.7.8\n")
            path = fh.name
        try:
            config.LOCAL_BLOCKLIST_PATH = path
            self.assertEqual(enrich.local_blocklist_ips(), {"1.2.3.4", "5.6.7.8"})
        finally:
            os.unlink(path)


class TestCheckIpFeeds(EnrichTestCase):

    def test_no_ip_returns_none(self):
        self.assertIsNone(enrich.check_ip_feeds(""))
        self.assertIsNone(enrich.check_ip_feeds(None))

    def test_no_hits_returns_none(self):
        config.THREAT_FEEDS = {"testfeed": "https://example.invalid/feed"}
        with mock.patch("sift.core.enrich._fetch_lines", return_value=["9.9.9.9"]):
            self.assertIsNone(enrich.check_ip_feeds("1.2.3.4"))

    def test_hit_in_configured_feed(self):
        config.THREAT_FEEDS = {"testfeed": "https://example.invalid/feed"}
        with mock.patch("sift.core.enrich._fetch_lines", return_value=["1.2.3.4"]):
            result = enrich.check_ip_feeds("1.2.3.4")
        self.assertEqual(result, {"feeds": ["testfeed"]})

    def test_threat_feeds_disabled_skips_configured_feeds(self):
        config.ENABLE_THREAT_FEEDS = False
        config.THREAT_FEEDS = {"testfeed": "https://example.invalid/feed"}
        with mock.patch("sift.core.enrich._fetch_lines", return_value=["1.2.3.4"]) as fake:
            result = enrich.check_ip_feeds("1.2.3.4")
        fake.assert_not_called()
        self.assertIsNone(result)

    def test_hit_in_local_blocklist(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as fh:
            fh.write("1.2.3.4\n")
            path = fh.name
        try:
            config.LOCAL_BLOCKLIST_PATH = path
            result = enrich.check_ip_feeds("1.2.3.4")
        finally:
            os.unlink(path)
        self.assertEqual(result, {"feeds": ["local_blocklist"]})

    def test_hit_in_both_feed_and_local_blocklist(self):
        config.THREAT_FEEDS = {"testfeed": "https://example.invalid/feed"}
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as fh:
            fh.write("1.2.3.4\n")
            path = fh.name
        try:
            config.LOCAL_BLOCKLIST_PATH = path
            with mock.patch("sift.core.enrich._fetch_lines", return_value=["1.2.3.4"]):
                result = enrich.check_ip_feeds("1.2.3.4")
        finally:
            os.unlink(path)
        self.assertEqual(set(result["feeds"]), {"testfeed", "local_blocklist"})


if __name__ == "__main__":
    unittest.main()
