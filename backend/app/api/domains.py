"""Domain ingest + management endpoints."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import get_session
from ..models import Diff, Domain, Scan, interval_for_severity, utcnow
from ..storage import get_blob_store
from ..schemas import (
    DomainCreate,
    DomainDetail,
    DomainSummary,
    DomainUpdate,
    diff_to_out,
    domain_to_out,
    scan_to_out,
)
from ..services import providers, scanner
from ..services.provider_base import ScannerUnavailable

router = APIRouter(prefix="/api/domains", tags=["domains"])


def _require_scanner(name: str) -> None:
    """400 when the scanner has no credentials (e.g. GTI without GTI_API_KEY)."""
    try:
        providers.ensure_available(name)
    except ScannerUnavailable as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


async def _get_domain_or_404(session: AsyncSession, domain_id: int) -> Domain:
    domain = await session.get(Domain, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="domain not found")
    return domain


async def _domain_detail(session: AsyncSession, domain_id: int) -> DomainDetail:
    domain = await _get_domain_or_404(session, domain_id)
    scans = (
        await session.execute(
            select(Scan).where(Scan.domain_id == domain_id).order_by(Scan.id.desc())
        )
    ).scalars().all()
    latest_diff = (
        await session.execute(
            select(Diff).where(Diff.domain_id == domain_id).order_by(Diff.id.desc()).limit(1)
        )
    ).scalar_one_or_none()
    return DomainDetail(
        **domain_to_out(domain).model_dump(),
        scans=[scan_to_out(s) for s in scans],
        latest_diff=diff_to_out(latest_diff) if latest_diff else None,
    )


@router.post("", response_model=DomainDetail, status_code=201)
async def create_domain(payload: DomainCreate, session: AsyncSession = Depends(get_session)):
    _require_scanner(payload.scanner)
    # Severity is the only input to the cadence; interval_hours is what the
    # scheduler reads, so it is always set from it.
    interval = interval_for_severity(payload.severity)
    domain = Domain(
        url=_normalize_url(payload.url),
        label=payload.label,
        severity=payload.severity,
        interval_hours=interval,
        scanner=payload.scanner,
        # Stored explicitly, so a later change to CF_VISIBILITY does not flip it.
        visibility=payload.visibility or get_settings().default_visibility,
        active=True,
        # Schedule the first recurring scan up front. finalize_scan keeps this
        # moving afterwards, but it must be set here or a domain added without
        # an immediate scan (or whose first scan fails) is never scanned at all.
        next_scan_at=utcnow() + timedelta(hours=interval),
    )
    session.add(domain)
    await session.flush()

    first_scan_id = None
    if payload.scan_now:
        scan = await scanner.create_and_queue_scan(session, domain)
        first_scan_id = scan.id
    await session.commit()

    if first_scan_id is not None:
        scanner.spawn_scan(first_scan_id)
    return await _domain_detail(session, domain.id)


@router.get("", response_model=list[DomainSummary])
async def list_domains(session: AsyncSession = Depends(get_session)):
    domains = (await session.execute(select(Domain).order_by(Domain.id))).scalars().all()
    summaries: list[DomainSummary] = []
    for domain in domains:
        scan_count = (
            await session.execute(
                select(func.count(Scan.id)).where(Scan.domain_id == domain.id)
            )
        ).scalar_one()
        last_scan = (
            await session.execute(
                select(Scan).where(Scan.domain_id == domain.id).order_by(Scan.id.desc()).limit(1)
            )
        ).scalar_one_or_none()
        last_diff = (
            await session.execute(
                select(Diff).where(Diff.domain_id == domain.id).order_by(Diff.id.desc()).limit(1)
            )
        ).scalar_one_or_none()
        summaries.append(
            DomainSummary(
                **domain_to_out(domain).model_dump(),
                scan_count=scan_count,
                last_scan_status=last_scan.status.value if last_scan else None,
                last_diff_severity=last_diff.severity if last_diff else None,
                last_diff_changed=last_diff.changed if last_diff else None,
            )
        )
    return summaries


@router.get("/{domain_id}", response_model=DomainDetail)
async def get_domain(domain_id: int, session: AsyncSession = Depends(get_session)):
    return await _domain_detail(session, domain_id)


@router.patch("/{domain_id}", response_model=DomainDetail)
async def update_domain(
    domain_id: int, payload: DomainUpdate, session: AsyncSession = Depends(get_session)
):
    domain = await _get_domain_or_404(session, domain_id)
    # Validated before anything changes. Re-saving the current scanner is
    # allowed even if its key has since been removed.
    if payload.scanner is not None and payload.scanner != domain.scanner:
        _require_scanner(payload.scanner)
    if payload.label is not None:
        domain.label = payload.label
    if payload.severity is not None:
        interval = interval_for_severity(payload.severity)
        # Also re-applied when only the cadence is off (a row last written by an
        # older revision); a true no-op leaves the schedule alone.
        if payload.severity != domain.severity or domain.interval_hours != interval:
            domain.severity = payload.severity
            domain.interval_hours = interval
            # Re-base the next run, so raising the severity takes effect now
            # rather than after the previously scheduled (far future) time.
            domain.next_scan_at = (domain.last_scan_at or utcnow()) + timedelta(hours=interval)
    if payload.active is not None:
        domain.active = payload.active
    # Scanner and visibility apply to every scan not yet submitted, including
    # one already queued; a scan in flight finishes with what it started with.
    if payload.scanner is not None:
        domain.scanner = payload.scanner
    if payload.visibility is not None:
        domain.visibility = payload.visibility
    await session.commit()
    return await _domain_detail(session, domain_id)


@router.delete("/{domain_id}", status_code=204)
async def delete_domain(domain_id: int, session: AsyncSession = Depends(get_session)):
    domain = await _get_domain_or_404(session, domain_id)
    await session.delete(domain)
    await session.commit()
    # Rows cascade in the database; the artifacts they point at do not, and
    # would otherwise accumulate in the blob store forever.
    await get_blob_store().delete_prefix(f"domains/{domain_id}")


@router.post("/{domain_id}/scan", response_model=DomainDetail, status_code=202)
async def scan_domain(domain_id: int, session: AsyncSession = Depends(get_session)):
    domain = await _get_domain_or_404(session, domain_id)
    # Idempotent while a scan is in flight: repeated clicks (or an impatient
    # poller) must not queue a pile of duplicate scans against the same domain.
    # Note this deliberately ignores `active` -- pausing stops *scheduled*
    # scans, while this endpoint is an explicit manual override.
    if not await scanner.has_active_scan(session, domain_id):
        scan = await scanner.create_and_queue_scan(session, domain)
        await session.commit()
        scanner.spawn_scan(scan.id)
    return await _domain_detail(session, domain_id)
