"""Server startup — ThreadingHTTPServer setup and main()."""

from http.server import ThreadingHTTPServer

import config
from . import plugins
from .core import digest, enrichment
from .storage import db
from .routes import Handler, WEBHOOK_NORMALIZERS


def main():
    db.init_db()
    purged = db.purge_old_events(config.AUDIT_RETENTION_DAYS)
    plugins.load_plugins()
    # Recover any enrichment rows left pending by a previous run, then start the
    # background worker that drains the queue for the rest of this process.
    pending = db.count_pending_enrichments()
    _worker_thread, worker_stop = enrichment.start_worker()
    digest_stop = None
    if config.DIGEST_ENABLED:
        _digest_thread, digest_stop = digest.start_worker()
    server = ThreadingHTTPServer((config.HOST, config.PORT), Handler)
    print("\n  sift is listening")
    print(f"  dashboard : http://{config.HOST}:{config.PORT}/")
    sources = ", ".join(sorted(p.rsplit("/", 1)[1] for p in WEBHOOK_NORMALIZERS))
    print(f"  webhooks  : http://{config.HOST}:{config.PORT}/webhook/<source>  ({sources})")
    keys = []
    if config.ABUSEIPDB_KEY:
        keys.append("AbuseIPDB")
    if config.VIRUSTOTAL_KEY:
        keys.append("VirusTotal")
    if config.ENABLE_THREAT_FEEDS:
        keys.append(f"{len(config.THREAT_FEEDS)} threat feed(s)")
    if config.LOCAL_BLOCKLIST_PATH:
        keys.append("local blocklist")
    print(f"  enrichment: {', '.join(keys) if keys else 'off (no API keys set — that is fine)'}")
    if plugins.LOADED or plugins.FAILED:
        loaded = ", ".join(plugins.LOADED) if plugins.LOADED else "none"
        print(f"  plugins   : {len(plugins.LOADED)} loaded ({loaded})"
              + (f", {len(plugins.FAILED)} skipped — see warnings above" if plugins.FAILED else ""))
    if config.THEHIVE_URL and not config.THEHIVE_URL.startswith("https://"):
        print("  WARNING: THEHIVE_URL is not https — API token will be sent in cleartext\n")
    if purged:
        print(f"  audit     : purged {purged} events older than {config.AUDIT_RETENTION_DAYS} days")
    if pending:
        print(f"  enrichment: {pending} alert(s) queued from a previous run — retrying")
    if not db.has_any_user():
        print("  AUTH: no users configured — run `python cli.py init-user` to add one")
    if config.DIGEST_ENABLED:
        print(f"  digest    : on, every {config.DIGEST_INTERVAL_HOURS}h"
              + ("" if config.SMTP_HOST else " — WARNING: SMTP_HOST not set, digest will never send"))
    print("  Ctrl-C to stop\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  stopped")
    finally:
        worker_stop.set()
        if digest_stop:
            digest_stop.set()
        server.shutdown()
