"""ORM models: Domain, Scan, Diff.

Datetimes are stored as naive UTC for consistent comparisons across SQLite and
Postgres (neither stores tz reliably in the same way); always use ``utcnow()``.
"""

from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Literal

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
)
from sqlalchemy import Enum as SAEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    """Naive UTC timestamp."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# A domain's severity tag sets how often it is scanned. This mapping is the single
# source of truth: the API derives Domain.interval_hours from it (which is what
# the scheduler reads), and the db.py backfill builds its SQL from it.
DomainSeverity = Literal["high", "medium", "low"]
SEVERITY_INTERVAL_HOURS: dict[str, float] = {
    "high": 24.0,     # daily
    "medium": 168.0,  # weekly
    "low": 720.0,     # monthly (30 days)
}
DEFAULT_DOMAIN_SEVERITY: DomainSeverity = "medium"


def interval_for_severity(severity: str) -> float:
    """Scan interval, in hours, for a domain severity."""
    return SEVERITY_INTERVAL_HOURS[severity]


def severity_for_interval(hours: float | None) -> str:
    """The severity whose cadence covers ``hours``: <=24h high, <=168h medium, else low.

    Used to tag domains that predate severity. ``None`` maps to the most frequent
    tier, matching the scheduler's fallback to the (daily) default interval.
    """
    tiers = sorted(SEVERITY_INTERVAL_HOURS.items(), key=lambda item: item[1])
    if hours is None:
        return tiers[0][0]
    for severity, cadence in tiers:
        if hours <= cadence:
            return severity
    return tiers[-1][0]


class ScanStatus(str, enum.Enum):
    QUEUED = "QUEUED"          # created, not yet submitted to its scanner
    SUBMITTED = "SUBMITTED"    # submitted, awaiting the scanner's result
    FETCHING = "FETCHING"      # result ready, downloading artifacts
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(String(2048), index=True)
    label: Mapped[str | None] = mapped_column(String(255), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    # high | medium | low (see SEVERITY_INTERVAL_HOURS). A plain string rather than
    # a native enum, so adding the column to an existing database is one ADD COLUMN.
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DEFAULT_DOMAIN_SEVERITY
    )
    # Always the severity's cadence; set alongside it by the API.
    interval_hours: Mapped[float] = mapped_column(
        Float, default=SEVERITY_INTERVAL_HOURS[DEFAULT_DOMAIN_SEVERITY]
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    next_scan_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)

    # Which scan provider scans this domain: cloudflare | siteshot | gti
    # (see services/providers.py). Changes apply to scans not yet submitted.
    scanner: Mapped[str] = mapped_column(
        String(32), default="cloudflare", server_default="cloudflare"
    )
    # "public" | "private", for scanners that support it (Cloudflare: Public vs
    # Unlisted). NULL on domains created before this existed: they follow the
    # CF_VISIBILITY default, which is what they were scanned with until now.
    visibility: Mapped[str | None] = mapped_column(String(16), nullable=True)

    scans: Mapped[list["Scan"]] = relationship(
        back_populates="domain",
        cascade="all, delete-orphan",
        order_by="Scan.created_at",
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(
        ForeignKey("domains.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[ScanStatus] = mapped_column(
        SAEnum(ScanStatus), default=ScanStatus.QUEUED, index=True
    )
    # The scanner this scan ran with, fixed once it is submitted (until then it
    # follows the domain's setting).
    scanner: Mapped[str] = mapped_column(
        String(32), default="cloudflare", server_default="cloudflare"
    )
    # The provider's scan reference: Cloudflare scan uuid, GTI analysis id or
    # Site-Shot capture id. The column name predates multi-scanner support.
    cf_scan_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    # "public" | "private" as submitted, for scanners with a visibility option.
    visibility: Mapped[str | None] = mapped_column(String(16), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # Highlights parsed from the scanner's result JSON (full JSON kept in `result`).
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    final_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    page_title: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    verdict_malicious: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    # DNS snapshot (NS/MX/TXT/SPF/DMARC) captured when the scan completes.
    dns_records: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # BlobStore keys for the captured artifacts.
    screenshot_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    dom_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
    har_key: Mapped[str | None] = mapped_column(String(512), nullable=True)

    domain: Mapped["Domain"] = relationship(back_populates="scans")


class Diff(Base):
    __tablename__ = "diffs"
    # One diff per ordered scan pair. Enforced in the database so that two
    # workers finalizing the same scan concurrently cannot both insert one.
    # Existing databases get this via _INDEX_MIGRATIONS in db.py.
    __table_args__ = (
        Index("ux_diffs_scan_pair", "from_scan_id", "to_scan_id", unique=True),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(
        ForeignKey("domains.id", ondelete="CASCADE"), index=True
    )
    from_scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    to_scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    changed: Mapped[bool] = mapped_column(Boolean, default=False)
    severity: Mapped[str] = mapped_column(String(16), default="none")  # none|low|medium|high
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    screenshot_diff_key: Mapped[str | None] = mapped_column(String(512), nullable=True)
