import os
import shutil
import sys
import tempfile
import textwrap
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from sift import plugins
from sift.handlers.webhooks import WEBHOOK_NORMALIZERS

GOOD_PLUGIN = textwrap.dedent("""
    def my_signal(alert, ctx):
        if alert.get("src_user") == "eve":
            return {"label": "Plugin signal", "points": 40, "detail": "eve is watched"}
        return None

    def my_normalizer(raw):
        if "acme_msg" not in raw:
            return None
        return {"source": "acme", "rule_id": "A1", "rule_desc": raw["acme_msg"],
                "rule_level": 6, "src_ip": raw.get("ip"), "src_user": None,
                "target": None, "file_hash": None, "timestamp": None, "raw": raw}

    CALLS = []

    def my_action(alert_id, alert, score, receipt):
        CALLS.append(alert_id)

    def register(sift):
        sift.add_signal(my_signal)
        sift.add_normalizer("/webhook/acme", my_normalizer)
        sift.add_action(my_action)
""")


class TestPluginLoader(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        plugins._reset()
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, name, source):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as fh:
            fh.write(source)

    def test_loads_all_three_extension_points(self):
        self._write("good.py", GOOD_PLUGIN)
        plugins.load_plugins(self.dir)
        self.assertEqual(plugins.LOADED, ["good.py"])
        self.assertEqual(plugins.FAILED, [])
        self.assertEqual(len(plugins.SIGNALS), 1)
        self.assertEqual(len(plugins.ACTIONS), 1)
        self.assertIn("/webhook/acme", WEBHOOK_NORMALIZERS)
        alert = WEBHOOK_NORMALIZERS["/webhook/acme"]({"acme_msg": "hi", "ip": "1.2.3.4"})
        self.assertEqual(alert["rule_desc"], "hi")

    def test_broken_plugin_is_skipped_others_load(self):
        self._write("aaa_broken.py", "this is not python (")
        self._write("bbb_good.py", GOOD_PLUGIN)
        plugins.load_plugins(self.dir)
        self.assertEqual(plugins.LOADED, ["bbb_good.py"])
        self.assertEqual(len(plugins.FAILED), 1)
        self.assertEqual(plugins.FAILED[0][0], "aaa_broken.py")

    def test_plugin_without_register_fails_cleanly(self):
        self._write("noreg.py", "X = 1\n")
        plugins.load_plugins(self.dir)
        self.assertEqual(plugins.LOADED, [])
        self.assertIn("register", plugins.FAILED[0][1])

    def test_half_registered_plugin_is_rolled_back(self):
        self._write("half.py", textwrap.dedent("""
            def sig(alert, ctx): return None
            def register(sift):
                sift.add_signal(sig)
                raise RuntimeError("boom after registering a signal")
        """))
        plugins.load_plugins(self.dir)
        self.assertEqual(plugins.SIGNALS, [])
        self.assertEqual(len(plugins.FAILED), 1)

    def test_builtin_route_cannot_be_shadowed(self):
        self._write("shadow.py", textwrap.dedent("""
            def fn(raw): return None
            def register(sift):
                sift.add_normalizer("/webhook/wazuh", fn)
        """))
        original = WEBHOOK_NORMALIZERS["/webhook/wazuh"]
        plugins.load_plugins(self.dir)
        self.assertEqual(len(plugins.FAILED), 1)
        self.assertIs(WEBHOOK_NORMALIZERS["/webhook/wazuh"], original)

    def test_route_must_be_under_webhook(self):
        self._write("badroute.py", textwrap.dedent("""
            def fn(raw): return None
            def register(sift):
                sift.add_normalizer("/login", fn)
        """))
        plugins.load_plugins(self.dir)
        self.assertEqual(len(plugins.FAILED), 1)
        self.assertNotIn("/login", WEBHOOK_NORMALIZERS)

    def test_reload_replaces_previous_state(self):
        self._write("good.py", GOOD_PLUGIN)
        plugins.load_plugins(self.dir)
        plugins.load_plugins(self.dir)
        self.assertEqual(len(plugins.SIGNALS), 1)
        self.assertEqual(len(plugins.ACTIONS), 1)
        os.unlink(os.path.join(self.dir, "good.py"))
        plugins.load_plugins(self.dir)
        self.assertEqual(plugins.SIGNALS, [])
        self.assertNotIn("/webhook/acme", WEBHOOK_NORMALIZERS)

    def test_disabled_via_config(self):
        import config
        self._write("good.py", GOOD_PLUGIN)
        config.ENABLE_PLUGINS = False
        try:
            plugins.load_plugins(self.dir)
            self.assertEqual(plugins.LOADED, [])
            self.assertEqual(plugins.SIGNALS, [])
        finally:
            config.ENABLE_PLUGINS = True

    def test_missing_directory_is_fine(self):
        plugins.load_plugins(os.path.join(self.dir, "does-not-exist"))
        self.assertEqual(plugins.LOADED, [])

    def test_underscore_files_ignored(self):
        self._write("_helper.py", "raise RuntimeError('should never be imported')")
        plugins.load_plugins(self.dir)
        self.assertEqual(plugins.FAILED, [])

    def test_run_actions_isolates_failures(self):
        calls = []
        plugins.ACTIONS.append(lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
        plugins.ACTIONS.append(lambda *a: calls.append(a[0]))
        plugins.run_actions(7, {}, 99, [])
        self.assertEqual(calls, [7])


class TestPluginSignalInScorer(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        import config as cfg
        cfg.DB_PATH = self._tmp.name
        from sift.storage import db
        db.init_db()

    def tearDown(self):
        plugins._reset()
        shutil.rmtree(self.dir, ignore_errors=True)
        os.unlink(self._tmp.name)

    def test_plugin_signal_lands_on_the_receipt(self):
        with open(os.path.join(self.dir, "watch.py"), "w", encoding="utf-8") as fh:
            fh.write(GOOD_PLUGIN)
        plugins.load_plugins(self.dir)
        from sift.core.scorer import score_alert
        alert = {"source": "wazuh", "rule_id": "R1", "rule_desc": "test",
                 "rule_level": 0, "src_ip": "9.9.9.9", "src_user": "eve",
                 "target": "host1", "file_hash": None, "raw": {}}
        score, verdict, receipt = score_alert(alert)
        labels = [line["label"] for line in receipt]
        self.assertIn("Plugin signal", labels)
        self.assertGreaterEqual(score, 40)


if __name__ == "__main__":
    unittest.main()
