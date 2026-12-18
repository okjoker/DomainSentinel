"""Async SQLAlchemy engine, session factory and schema bootstrap."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from pathlib import Path

from sqlalchemy import case, event, func, update
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from .config import get_settings

logger = logging.getLogger("domainsentinel.db")


class Base(DeclarativeBase):
    pass


_settings = get_settings()
engine = create_async_engine(_settings.database_url, future=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


if _settings.database_url.startswith("sqlite"):

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:
        """SQLite ignores FK constraints unless this pragma is set, per connection.

        Without it every ``ondelete="CASCADE"`` in the models is inert, so
        deleting a domain silently leaves its diff rows behind (and the API
        keeps serving them). Postgres enforces FKs natively.
        """
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def _ensure_sqlite_dir(database_url: str) -> None:
    """Create the parent directory for a SQLite file so the engine can open it."""
    marker = "sqlite+aiosqlite:///"
    if database_url.startswith(marker):
        raw_path = database_url[len(marker):]
        if raw_path and raw_path != ":memory:":
            Path(raw_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session


# Columns added after the initial release; create_all does not alter existing
# tables, so they are backfilled with ADD COLUMN (works on SQLite and Postgres).
_COLUMN_MIGRATIONS = [
    ("scans", "dns_records", "JSON"),
    # Nullable when added this way (NOT NULL only on fresh tables): existing rows
    # are filled in by _backfill_domain_severity, and an older revision still
    # serving mid-deploy inserts without it (schemas.domain_to_out covers that).
    ("domains", "severity", "VARCHAR(16)"),
    # Scanner choice. The DEFAULT fills existing rows (every domain and scan so
    # far used Cloudflare) and inserts from an older revision mid-deploy; the
    # code also reads NULL as "cloudflare".
    ("domains", "scanner", "VARCHAR(32) DEFAULT 'cloudflare'"),
    ("scans", "scanner", "VARCHAR(32) DEFAULT 'cloudflare'"),
    # NULL means "not chosen": the domain keeps following CF_VISIBILITY, which is
    # what it has been scanned with so far.
    ("domains", "visibility", "VARCHAR(16)"),
    ("scans", "visibility", "VARCHAR(16)"),
]

# Columns widened after the initial release, as (table, column, length). Postgres
# only: SQLite does not enforce VARCHAR lengths, and cannot ALTER COLUMN anyway.
_COLUMN_WIDENINGS = [
    # Provider scan refs: GTI analysis ids (~77 chars) outgrew Cloudflare's uuids.
    ("scans", "cf_scan_id", 255),
]

# Indexes added after the initial release. create_all only creates indexes
# alongside a *new* table, so existing databases need them issued explicitly.
# These mirror the models' ``__table_args__`` (which cover fresh databases).
_INDEX_MIGRATIONS = [
    (
        "diffs",
        "ux_diffs_scan_pair",
        "CREATE UNIQUE INDEX ux_diffs_scan_pair ON diffs (from_scan_id, to_scan_id)",
    ),
]


def _backfill_domain_severity(conn) -> None:
    """Tag domains that predate ``severity`` from the interval they already have.

    The SQL form of ``models.severity_for_interval`` (the first tier whose cadence
    covers the interval, else the slowest; NULL counts as the most frequent), built
    from the same mapping. interval_hours is then snapped to that tier's cadence so
    tag and schedule agree. Every existing domain was on the 24h default, so they
    become "high" and stay daily. Only NULL severities are touched: idempotent.
    """
    # Imported here, not at module level: models imports Base from this module.
    from .models import SEVERITY_INTERVAL_HOURS, Domain

    tiers = sorted(SEVERITY_INTERVAL_HOURS.items(), key=lambda item: item[1])
    *faster, (slowest, slowest_hours) = tiers
    domains = Domain.__table__
    # Core expressions rather than text(): the bound values get typed (and cast
    # on asyncpg), which untyped parameters in CASE ... THEN would not be.
    legacy = func.coalesce(domains.c.interval_hours, tiers[0][1])
    conn.execute(
        update(domains)
        .where(domains.c.severity.is_(None))
        .values(
            # Both SET expressions read the row as it was before the update.
            severity=case(*[(legacy <= hours, name) for name, hours in faster], else_=slowest),
            interval_hours=case(
                *[(legacy <= hours, hours) for _, hours in faster], else_=slowest_hours
            ),
        )
    )


# Data fixes for a column in _COLUMN_MIGRATIONS, run in the same transaction
# right after it is added to an existing table. Fresh tables never need them.
_COLUMN_BACKFILLS = {
    ("domains", "severity"): _backfill_domain_severity,
}


def _apply_column_migrations(conn) -> None:
    inspector = sa_inspect(conn)
    tables = set(inspector.get_table_names())
    for table, column, ddl_type in _COLUMN_MIGRATIONS:
        if table in tables:
            existing = {c["name"] for c in inspector.get_columns(table)}
            if column not in existing:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_type}"))
                backfill = _COLUMN_BACKFILLS.get((table, column))
                if backfill is not None:
                    backfill(conn)


def _apply_column_widenings(conn) -> None:
    if conn.dialect.name != "postgresql":
        return
    inspector = sa_inspect(conn)
    tables = set(inspector.get_table_names())
    for table, column, length in _COLUMN_WIDENINGS:
        if table not in tables:
            continue  # create_all builds it at the current width
        current = next((c for c in inspector.get_columns(table) if c["name"] == column), None)
        current_length = getattr(current["type"], "length", None) if current else None
        if current_length is not None and current_length < length:
            # Widening a varchar is a catalog-only change on Postgres (no rewrite).
            conn.execute(text(f"ALTER TABLE {table} ALTER COLUMN {column} TYPE VARCHAR({length})"))


def _index_missing(conn, table: str, index: str) -> bool:
    inspector = sa_inspect(conn)
    if table not in inspector.get_table_names():
        return False  # create_all will build the table with its indexes
    return index not in {i["name"] for i in inspector.get_indexes(table)}


async def _apply_index_migrations() -> None:
    """Add post-release indexes, each in its own transaction.

    Isolated per index so that a failure (pre-existing rows that violate a new
    unique index) cannot abort the other migrations -- on Postgres one failed
    statement poisons the whole transaction.
    """
    for table, index, ddl in _INDEX_MIGRATIONS:
        try:
            async with engine.begin() as conn:
                if not await conn.run_sync(_index_missing, table, index):
                    continue
                await conn.execute(text(ddl))
        except Exception:  # noqa: BLE001 — non-fatal; the app runs without it
            logger.warning(
                "could not create index %s on %s (conflicting rows?); "
                "duplicate protection is not active",
                index,
                table,
                exc_info=True,
            )


async def init_db() -> None:
    """Create tables if they do not exist (MVP; Alembic can replace this later)."""
    _ensure_sqlite_dir(_settings.database_url)
    from . import models  # noqa: F401  (register models on Base.metadata)

    async with engine.begin() as conn:
        await conn.run_sync(_apply_column_migrations)
        await conn.run_sync(_apply_column_widenings)
        await conn.run_sync(Base.metadata.create_all)
    await _apply_index_migrations()
