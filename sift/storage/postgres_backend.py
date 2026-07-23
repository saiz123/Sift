"""
PostgreSQL storage backend — opt-in, work in progress.

Selected with ``SIFT_STORAGE=postgres`` and a DSN in ``SIFT_DB_DSN``, for teams
whose alert volume outgrows SQLite's single-file write contention. The psycopg
driver is imported lazily inside connect(), so selecting SQLite (the default)
never requires it and sift stays clone-and-run.

Query support across db.py is still being ported; connect() raises a clear error
until it lands, rather than half-working. SQLite remains fully supported.
"""

NAME = "postgres"
# PostgreSQL's DB-API paramstyle is "%s", vs SQLite's "?". db.py will consult
# this once its queries are parameterised through the active backend.
PLACEHOLDER = "%s"


def connect():
    if not getattr(__import__("config"), "DB_DSN", ""):
        raise ValueError(
            "SIFT_STORAGE=postgres requires a connection string in SIFT_DB_DSN."
        )
    try:
        import psycopg  # noqa: F401  (lazy: only needed when Postgres is selected)
    except ImportError as exc:
        raise RuntimeError(
            "The PostgreSQL backend needs the 'psycopg' driver "
            "(pip install psycopg[binary]); it is not installed."
        ) from exc
    raise NotImplementedError(
        "The PostgreSQL backend is not yet available for general use. "
        "Set SIFT_STORAGE=sqlite (the default) for now."
    )
