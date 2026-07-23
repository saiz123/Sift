# sift — Engineering Goals

A living checklist of what we're building next and why. Ordered by dependency
and risk. Check items off as they land; keep the "Status" line current. The
full rationale lives alongside each phase.

**Constraints (non-negotiable, apply to every goal below):** zero required
third-party dependencies on the default path, no AI-model dependency, no paid
API, no ongoing cost, single-tenant by design. Optional self-hosted
integrations (Postgres, TheHive, ServiceNow) are fine — never required.

**Status:** Phase 1 complete (1a, 1b, 1c). Full suite green at 333.
Reliability foundation done — next up is Phase 2 (v2.0 pluggable storage).

---

## Phase 0 — Test-coverage foundation ✅ DONE

Closed the three coverage gaps that made later refactors risky.

- [x] `tests/test_enrich.py` — enrich.py had zero tests (AbuseIPDB/VirusTotal
      parsing, cache TTL, threat-feed refresh/fallback, local blocklist).
- [x] Direct normalizer tests: Elastic, GuardDuty, M365, CrowdStrike, osquery,
      generic (previously only exercised indirectly via the eval sample).
- [x] `tests/test_ui_pages.py` — rendering paths (dashboard, alert detail,
      cases, metrics, /me, /users, /audit, /account, /login) had no coverage.
- [x] Full suite green: 314 tests.

## Phase 1 — Reliability foundation (in progress)

Prerequisites and de-riskers for the v2.0 storage rewrite.

### 1a — Numbered migration framework  ✅ DONE
`init_db()` had accreted ad-hoc `ALTER TABLE ADD COLUMN` checks that couldn't
express Postgres DDL and blocked Phase 2.
- [x] `schema_migrations(version, applied_at)` table.
- [x] Ordered `MIGRATIONS` list; `run_migrations()` applies unrecorded
      versions in order, each committed on its own, idempotently.
- [x] Folded the current schema into migration 1; historical `ADD COLUMN`s into
      numbered follow-ups (behavior-preserving on existing DBs). Split the
      every-boot session-token purge into `_startup_hygiene()`.
- [x] `tests/test_migrations.py` (9 tests): fresh DB reaches head; a
      pre-framework DB upgrades cleanly, preserves data, purges legacy tokens,
      idempotent. Full suite green at 323.

### 1b — Durable enrichment queue  ✅ DONE
Ingest fired a fire-and-forget daemon thread; a crash mid-enrichment silently
lost the rescore. Now durable, stdlib-only.
- [x] `pending_enrichments` table (migration 5) + db queue helpers.
- [x] `sift/core/enrichment.py`: single background worker claims due rows,
      reconstructs each alert from its stored source + raw payload
      (`normalize.reconstruct_alert`, preserving the source timestamp), runs
      `enrich_and_rescore`, deletes on success, exponential-backoff retry to a
      cap on failure. Started in `server.main()`; drains leftovers on startup.
- [x] Ingest now enqueues instead of spawning a thread.
- [x] `tests/test_enrichment_queue.py` (9 tests): enqueue→drain, reconstruction
      fidelity, restart-recovery, retry/backoff, give-up-after-max, orphan
      cleanup, worker lifecycle.

### 1c — Structured logging & self-observability  ✅ DONE
- [x] `sift/log.py` (stdlib `logging`, `SIFT_LOG_LEVEL`, own namespace/handler);
      replaced all 17 scattered `print(..., file=sys.stderr)` diagnostics across
      enrich, scorer, enrichment, ingest, plugins, notify. Startup banner and
      request access logs stay on `print` (console UX, not diagnostics).
- [x] `/healthz` now reports `pending_enrichments` depth + a `db_query_ms`
      responsiveness sample (503/"degraded" if the DB read fails); tests added.

## Phase 2 — v2.0: pluggable storage / Postgres (major update)

The one publicly-committed milestone. SQLite stays default; Postgres opt-in.
- [ ] Extract the storage interface; make `db` a façade (keep 119 call sites
      working unchanged).
- [ ] Split SQL into `sift/storage/sqlite_backend.py`; keep policy
      (Wilson/trust math) backend-agnostic.
- [ ] `sift/storage/postgres_backend.py` behind `SIFT_STORAGE`/`SIFT_DB_DSN`;
      `psycopg` imported lazily so the default path stays zero-dep.
- [ ] Per-backend dialect hook in `run_migrations`.
- [ ] Replace `BEGIN IMMEDIATE` writer-serialization with row-level locking on
      Postgres.
- [ ] Run the full suite against both backends; add a concurrency test.

## Phase 3 — Detection & data-source breadth (features)

- [ ] New normalizers: Sentinel/Azure Monitor, Google SecOps, Zeek, Sysmon,
      Palo Alto/Fortinet (each: `normalize_*` fn + route + sample + tests).
- [ ] New stdlib scoring signals: DNS-tunneling entropy, LOLBin keywords,
      process-lineage anomaly, refined impossible-travel.
- [ ] Grow `eval/labeled_sample.jsonl`; wire `cli.py eval` into CI as a
      precision/recall gate.
- [ ] Expand the ATT&CK keyword table.

## Phase 4 — Team workflow & UX (features)

- [ ] Saved filters / named dashboard views per user.
- [ ] Case-level triage (verdict/notes/assignment as a unit).
- [ ] Digest + `smtplib` email notification channels.
- [ ] Bulk reassign / bulk snooze-with-reason / CSV export.

---

## Sequencing

```
Phase 1 ──► Phase 2      (1a migrations gate Postgres DDL)
Phase 3, Phase 4         independent of storage; can run in parallel
```
