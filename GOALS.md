# sift — Engineering Goals

A living checklist of what we're building next and why. Ordered by dependency
and risk. Check items off as they land; keep the "Status" line current. The
full rationale lives alongside each phase.

**Constraints (non-negotiable, apply to every goal below):** zero required
third-party dependencies on the default path, no AI-model dependency, no paid
API, no ongoing cost, single-tenant by design. Optional self-hosted
integrations (Postgres, TheHive, ServiceNow) are fine — never required.

**Status:** Phase 1 complete. Phase 2 complete — 2.1 (backend seam), 2.2 (split
SQL from policy), and 2.3 (Postgres backend + concurrency) all done and merged
via PR #6. Phase 3 (detection & data-source breadth) complete and merged via
PR #7 — 6 new normalizers, 4 new scoring signals, the eval/CI precision-recall
gate, and ATT&CK keyword expansion. Phase 4 (team workflow & UX) is complete
— saved filters (migration 6), bulk actions (migration 7), case-level triage
(migration 8), and digest + email (migrations 9-10) all done and merged via
PR #8. Full suite green at 512 after a post-merge fix (case-level "assign to
any user", not just self-claim). Next: whatever's asked for next.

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
Done incrementally, each step keeping the suite green.

### 2.1 — Backend seam + config  ✅ DONE
- [x] `SIFT_STORAGE` (sqlite|postgres) + `SIFT_DB_DSN` config, documented in
      `.env.example`.
- [x] `sift/storage/sqlite_backend.py` owns `connect()` + placeholder style;
      `db.connect()` delegates via `db.get_backend()`.
- [x] `sift/storage/postgres_backend.py`: lazily imports `psycopg`, raises clear
      errors (no DSN / driver missing / not-yet-ported) so the seam is honest
      and the default path stays zero-dep.
- [x] `tests/test_storage_backend.py` (7 tests): selection, unknown backend,
      sqlite init, postgres stub error paths.

### 2.2 — Split SQL from policy  ✅ DONE
- [x] Moved every raw SQL statement out of `sift/storage/db.py` into
      `sqlite_backend.py` (schema/migrations, audit log, alerts + scope/filter
      clause building, assignment, scopes, analyst stats + learning loop,
      snooze/history signals, case correlation, metrics, enrichment cache +
      queue, authentication). db.py keeps the policy: Wilson/trust math,
      verdict/overturn semantics, window computation, JSON marshaling,
      password/token crypto, audit-never-breaks-ingest.
- [x] Per-backend migrations: the ordered `MIGRATIONS` list (with its
      dialect-specific DDL) lives in the backend; `db.run_migrations()` keeps
      the version-ledger policy and resolves the active backend's list, so
      Postgres DDL (SERIAL vs AUTOINCREMENT…) slots in at this boundary.
- [x] `record_feedback`'s writer serialization is now
      `backend.begin_write_transaction()` (SQLite: BEGIN IMMEDIATE) — the
      hook Postgres will replace with row-level locking in 2.3.
- [x] `postgres_backend` raises a clear NotImplementedError for every
      unported interface function (module `__getattr__`), never a bare
      AttributeError. Full suite green at 340.

### 2.3 — Postgres backend + concurrency  ✅ DONE
- [x] Postgres backend implemented behind the interface. Dialect-portable SQL
      shared from `sift/storage/_queries.py` (written with `?`); the backend's
      `_Conn` wrapper rewrites placeholders to `%s` and gives an sqlite3.Row-like
      row factory, so only the ~16 genuinely divergent statements (identity DDL,
      information_schema, regex hygiene, `position()`, `::int` sums, `RETURNING`,
      `ON CONFLICT DO NOTHING`, `FOR UPDATE`) are backend-specific.
- [x] `BEGIN IMMEDIATE` writer-serialization replaced by row-level locking on
      Postgres: `begin_write_transaction` is a no-op and `get_alert_for_feedback`
      takes a `FOR UPDATE` lock; SQLite path unchanged.
- [x] Full suite runs against both backends — `SIFT_TEST_PG_DSN=<dsn> python -m
      unittest discover -s tests` flips the whole suite to Postgres (schema reset
      per test); unset, it's SQLite exactly as before. Added
      `tests/test_concurrency.py` (verified to catch a missing writer lock).
      `psycopg[binary]` is an opt-in extra; the default path stays zero-dep.
- [x] Verified end-to-end against PostgreSQL 16 (Docker): 342 tests OK, only the
      5 SQLite-specific migration tests skipped; concurrency tests pass on the
      FOR UPDATE path too.

## Phase 3 — Detection & data-source breadth (features)  ✅ DONE

Detailed per-track breakdown (exact field mappings, chunk order, config knobs):
[`goals/`](goals/README.md).

- [x] New normalizers: Sentinel/Azure Monitor, Google SecOps, Zeek, Sysmon,
      Palo Alto/Fortinet (each: `normalize_*` fn + route + sample + tests).
      See [goals/phase3-normalizers.md](goals/phase3-normalizers.md). All 6
      landed; full suite green at 397.
- [x] New stdlib scoring signals: DNS-tunneling entropy, LOLBin keywords,
      process-lineage anomaly, refined impossible-travel.
      See [goals/phase3-scoring-signals.md](goals/phase3-scoring-signals.md).
      All 4 landed; full suite green at 426.
- [x] Grow `eval/labeled_sample.jsonl`; wire `cli.py eval` into CI as a
      precision/recall gate. See [goals/phase3-eval-ci.md](goals/phase3-eval-ci.md).
      12 -> 24 examples; triage recall 0.833 -> 0.917 on the real engine.
- [x] Expand the ATT&CK keyword table.
      See [goals/phase3-attack-keywords.md](goals/phase3-attack-keywords.md).
      9 new keywords, 5 new technique names, Google SecOps native-ID branch.
      Full suite green at 437.

## Phase 4 — Team workflow & UX (features)  ✅ DONE

- [x] Saved filters / named dashboard views per user. Migration 6
      (`saved_filters`, unique per `(owner_username, name)`, upsert on
      re-save). `POST /saved-filters` (save/update), `POST
      /saved-filters/<id>/delete` (owner-scoped). Dashboard toolbar shows
      each as a chip linking to `/?{querystring}` plus a small ×-delete;
      a "Save view" mini-form canonicalizes the current filter via the
      existing `_filter_qs()`. No new capability — any logged-in user
      manages only their own views, same visibility model as `/account`.
      12 new tests (`tests/test_saved_filters.py`); full suite green at 451.
- [x] Case-level triage (verdict/notes/assignment as a unit). Migration 8
      adds a first-class-but-lazy `cases(dimension, value)` row, created on
      first interaction/view — membership itself stays virtual/query-time,
      unchanged. `assign_case` (claim), `update_case_notes`, and `close_case`
      (applies a verdict to every current member via a new shared
      `db.bulk_apply_feedback`, extracted from bulk-feedback's old inline
      loop so both call one function) are all scoped the same way
      `bulk_reassign` is — a scoped user only acts on members they can see.
      New routes `POST /case/<dim>/<val>/notes`, `/close`, `/reopen`; close
      gated on `{assign, triage}` (it applies a verdict), the rest on
      `{assign}`. Explicit design guarantee: an alert arriving into a closed
      case's bucket *never* silently inherits the case's verdict — it keeps
      its own scorer-assigned verdict, and the case page shows a "new alerts
      since closed" banner with a manual, audited Reopen action instead of
      auto-reopening. Follow-up caught in review: the original `/claim` only
      ever assigns the case to the acting analyst — no way for an admin to
      assign a case to someone else without claiming it themselves first,
      even though the case's own alert table already supports arbitrary
      reassignment. Added `POST /case/<dim>/<val>/assign` (same `{assign}`
      gate, reuses `db.assign_case` which already took an arbitrary
      username) plus an "assign to…" dropdown next to Claim all. 23 new
      tests total (`tests/test_case_triage.py`), including a direct
      regression test for the no-silent-inheritance guarantee; full suite
      green at 512.
- [x] Digest + `smtplib` email notification channels. Migration 9
      (`users.email`), migration 10 (`digest_state`, a global singleton row
      tracking `last_sent_at` — a per-recipient table would handle crash-
      recovery more granularly but wasn't worth the added complexity for
      this low-stakes failure mode; noted as a place to split further if it
      ever matters). New `sift/core/digest.py` mirrors `enrichment.py`'s
      run_cycle/run_worker/start_worker shape, started from `server.py`
      only when `SIFT_DIGEST_ENABLED=1` (off by default) and a no-op
      without `SMTP_HOST`. Each cycle: skip if not due (`digest_due`, NULL
      `last_sent_at` = due immediately so a fresh install sends on first
      poll) → build each active-with-email user's new ESCALATE/REVIEW
      alerts since the last send, scoped via their own `list_scopes` →
      render plain-text → `smtplib` (STARTTLS or implicit SSL per
      `SMTP_USE_TLS`) → mark sent once, regardless of recipient count, so
      an empty mailbox list doesn't retrigger the check every poll. Users
      set their own email on `/account` (`POST /account/email`). 18 new
      tests (`tests/test_digest.py`, smtplib mocked per the plan — no
      in-process way to verify a real send, matching how `notify.py`'s own
      tests mock `urllib.request.urlopen`) plus 3 for the `/account/email`
      round trip in `tests/test_users.py`. Full suite green at 508.
      Verified live: ran the real `run_cycle()` pipeline (recipient lookup,
      alert filtering, rendering, state transition) against a running
      server's seeded data with only the final `smtplib` call swapped out.
- [x] Bulk reassign / bulk snooze-with-reason / CSV export. Migration 7
      (`alerts.snooze_reason`, shared by single and bulk snooze so a queue
      never shows some snoozed alerts with a reason and others without).
      `POST /bulk-assign` (gated on `{bulk, assign}`) and `POST /bulk-snooze`
      (gated on `{bulk, snooze}`) reuse the same checked-ids form as
      bulk-feedback via `formaction`, so no second selection UI. Both filter
      to visible ids before a single bulk UPDATE — out-of-scope ids are
      silently dropped, same visibility check as bulk-feedback. `GET
      /export.csv` (auth only, no new capability — it's exactly what the
      requesting session's dashboard already shows) streams the current
      filtered queue as CSV, capped at `EXPORT_MAX_ROWS` (default 50,000),
      excluding `raw_json`/`receipt_json`. 17 new tests
      (`tests/test_bulk_actions.py`); full suite green at 468.

---

## Sequencing

```
Phase 1 ──► Phase 2      (1a migrations gate Postgres DDL)
Phase 3, Phase 4         independent of storage; can run in parallel
```
