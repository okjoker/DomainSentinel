"""Async SQLAlchemy engine, session factory and schema bootstrap."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from pathlib import Path

from sqlalchemy import event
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


def _apply_column_migrations(conn) -> None:
    inspector = sa_inspect(conn)
    tables = set(inspector.get_table_names())
    for table, column, ddl_type in _COLUMN_MIGRATIONS:
        if table in tables:
            existing = {c["name"] for c in inspector.get_columns(table)}
            if column not in existing:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_type}"))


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
        await conn.run_sync(Base.metadata.create_all)
    await _apply_index_migrations()
