"""Scan lifecycle: QUEUED -> SUBMITTED -> FETCHING -> COMPLETED | FAILED.

Each scan runs on its domain's scanner (Cloudflare, Site-Shot or GTI; see
``providers``). Scanning is asynchronous, so a scan is advanced across several
steps: ``submit_scan`` hands it to the provider; ``finalize_scan`` polls the
provider and, once ready, collects + stores the result and artifacts and
computes a diff against the previous completed scan. ``tick`` is the idempotent
driver used by both the in-process scheduler and ``POST /api/cron/tick``;
``run_scan_now`` is the snappy fire-and-forget path used for on-demand scans
while the instance is warm.

Both drivers can be live at once (the scheduler is enabled by default *and*
on-demand scans spawn their own task), so every status transition is claimed
atomically -- see ``_claim``. An in-flight scan also blocks rescans of its
domain, so every non-terminal path is bounded by ``_timed_out``: a scan that
cannot make progress has to fail rather than wedge its domain forever.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy import update as sa_update
from sqlalchemy.exc import IntegrityError

from ..config import get_settings
from ..db import SessionLocal
from ..models import Diff, Domain, Scan, ScanStatus, utcnow
from ..storage import get_blob_store
from . import dns_records, providers
from .differ import ScanArtifacts, compute_diff
from .provider_base import ScannerRateLimited, ScannerUnavailable, ScanNotReady, ScanRequest

logger = logging.getLogger("domainsentinel.scanner")

_ACTIVE_STATUSES = (ScanStatus.QUEUED, ScanStatus.SUBMITTED, ScanStatus.FETCHING)

# Keep strong references to fire-and-forget tasks so they are not garbage collected.
_background_tasks: set[asyncio.Task] = set()


def spawn_scan(scan_id: int) -> None:
    """Run ``run_scan_now`` in the background without blocking the request."""
    if not get_settings().autostart_scans:
        return
    task = asyncio.create_task(run_scan_now(scan_id))
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


def _blob_key(domain_id: int, scan_id: int, name: str) -> str:
    return f"domains/{domain_id}/scans/{scan_id}/{name}"


async def create_and_queue_scan(session, domain: Domain) -> Scan:
    # Provisional: submit_scan re-reads the domain's scanner when it sends it.
    scan = Scan(
        domain_id=domain.id,
        status=ScanStatus.QUEUED,
        scanner=domain.scanner or providers.DEFAULT_SCANNER,
    )
    session.add(scan)
    await session.flush()
    return scan


async def has_active_scan(session, domain_id: int) -> bool:
    """True when a scan for this domain is queued or in flight."""
    count = (
        await session.execute(
            select(func.count(Scan.id)).where(
                Scan.domain_id == domain_id, Scan.status.in_(_ACTIVE_STATUSES)
            )
        )
    ).scalar_one()
    return bool(count)


def _started_at(scan: Scan):
    """When this scan began working: submission time, else creation time."""
    return scan.submitted_at or scan.created_at


def _timed_out(scan: Scan, settings) -> bool:
    """True once a scan has been in flight longer than the poll timeout.

    Checked on *every* non-terminal path, not just "result not ready", so a
    persistently rate-limited scan cannot sit in flight indefinitely. That
    matters because ``tick`` skips domains that have an active scan without
    advancing ``next_scan_at``: one wedged scan stops the domain being
    monitored at all.
    """
    started = _started_at(scan)
    if started is None:
        return False
    return (utcnow() - started).total_seconds() > settings.scan_poll_timeout_seconds


async def _fail(session, scan: Scan, message: str) -> None:
    scan.status = ScanStatus.FAILED
    scan.error = message
    await session.commit()


async def _claim(session, scan: Scan, expected: ScanStatus, new: ScanStatus) -> bool:
    """Atomically move ``scan`` from one status to another.

    Returns False when another worker got there first. The scheduler tick and
    the on-demand background task both drive the same rows; without this claim a
    single scan row is submitted to its scanner twice (double quota, and the
    second ``cf_scan_id`` orphans the first).
    """
    result = await session.execute(
        sa_update(Scan)
        .where(Scan.id == scan.id, Scan.status == expected)
        .values(status=new)
        .execution_options(synchronize_session=False)
    )
    await session.commit()
    await session.refresh(scan)
    return (result.rowcount or 0) == 1


def _scan_request(scan: Scan, domain: Domain) -> ScanRequest:
    return ScanRequest(
        url=domain.url,
        visibility=scan.visibility,
        screenshot_resolutions=tuple(get_settings().screenshot_resolution_list),
    )


async def submit_scan(session, scan: Scan, domain: Domain) -> bool:
    """QUEUED -> SUBMITTED. Returns True if submitted, False if it should be retried."""
    settings = get_settings()

    # Claimed before the network call so a concurrent driver cannot submit the
    # same scan. ``submitted_at`` stays unset until the scanner accepts it, which
    # keeps the timeout measured from creation while we are still retrying.
    if not await _claim(session, scan, ScanStatus.QUEUED, ScanStatus.SUBMITTED):
        return False

    # The domain's settings as of now: switching scanner or turning a domain
    # private applies to a scan that is still queued, not just to later ones.
    scan.scanner = domain.scanner or providers.DEFAULT_SCANNER
    try:
        provider = providers.get_provider(scan.scanner)
    except ScannerUnavailable as exc:
        await _fail(session, scan, str(exc))
        logger.warning("scan %s not submitted: %s", scan.id, exc)
        return False
    label = provider.info.label
    scan.visibility = (
        providers.effective_visibility(domain) if provider.info.supports_visibility else None
    )

    try:
        ref = await provider.submit(_scan_request(scan, domain))
    except ScannerRateLimited:
        if _timed_out(scan, settings):
            await _fail(session, scan, f"rate limited by {label}; gave up submitting")
            logger.warning("scan %s abandoned after repeated rate limits", scan.id)
            return False
        scan.status = ScanStatus.QUEUED  # release the claim so a later tick retries
        await session.commit()
        logger.info("rate limited submitting scan %s; will retry", scan.id)
        return False
    except Exception as exc:  # noqa: BLE001 — record and move on
        await _fail(session, scan, f"submit failed: {exc}")
        logger.warning("scan %s submit failed: %s", scan.id, exc)
        return False

    scan.cf_scan_id = ref
    scan.submitted_at = utcnow()
    await session.commit()
    return True


def _clip(value, length: int) -> str | None:
    """A text field cut to its column size (Postgres enforces VARCHAR lengths)."""
    return value[:length] if isinstance(value, str) and value else None


async def _store(blob, key: str, data: bytes, content_type: str, errors: list[str]) -> bool:
    try:
        await blob.put(key, data, content_type)
        return True
    except Exception as exc:  # noqa: BLE001 — an artifact we could not keep is a soft loss
        errors.append(f"{key.rsplit('/', 1)[-1]}: {exc}")
        return False


async def finalize_scan(session, scan: Scan, domain: Domain) -> bool:
    """SUBMITTED/FETCHING -> COMPLETED. Returns True when the scan reaches a terminal state."""
    settings = get_settings()
    blob = get_blob_store()

    try:
        provider = providers.get_provider(scan.scanner or providers.DEFAULT_SCANNER)
    except ScannerUnavailable as exc:  # e.g. its API key was removed mid-scan
        await _fail(session, scan, str(exc))
        return True
    label = provider.info.label

    if not scan.cf_scan_id:
        # Claimed for submission, but the scanner has not handed back an id yet --
        # or the worker died between the claim and the response. There is nothing
        # to poll; leave it for the submitter, bounded by the usual timeout.
        if _timed_out(scan, settings):
            await _fail(session, scan, f"no {label} scan id after submission")
            return True
        return False

    try:
        polled = await provider.poll(scan.cf_scan_id)
    except ScanNotReady:
        if _timed_out(scan, settings):
            await _fail(session, scan, f"timed out waiting for {label} result")
            return True
        return False
    except ScannerRateLimited:
        # Transient, but still bounded: an in-flight scan blocks its domain.
        if _timed_out(scan, settings):
            await _fail(session, scan, f"rate limited by {label}; gave up polling")
            return True
        return False
    except Exception as exc:  # noqa: BLE001
        await _fail(session, scan, f"result fetch failed: {exc}")
        return True

    # Claim the collect step so only one worker fetches results (for Site-Shot,
    # runs the billed capture), stores artifacts and computes the diff. A loser
    # reports whether the winner already reached a terminal state.
    if not await _claim(session, scan, ScanStatus.SUBMITTED, ScanStatus.FETCHING):
        return scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED)

    try:
        capture = await provider.collect(scan.cf_scan_id, _scan_request(scan, domain), polled)
    except (ScanNotReady, ScannerRateLimited) as exc:
        # "Come back later", e.g. GTI's report not indexed yet or Site-Shot out
        # of free workers: hand the claim back for a retry, still bounded.
        if _timed_out(scan, settings):
            if isinstance(exc, ScannerRateLimited):
                message = f"rate limited by {label}; gave up collecting results"
            else:
                message = f"timed out waiting for {label} results"
            await _fail(session, scan, message)
            return True
        scan.status = ScanStatus.SUBMITTED
        await session.commit()
        return False
    except Exception as exc:  # noqa: BLE001
        await _fail(session, scan, f"collect failed: {exc}")
        logger.warning("scan %s collect failed: %s", scan.id, exc)
        return True

    # Rate limiting on an optional artifact is a "come back later", not a missing
    # artifact, so the scan is handed back for a retry rather than completed with
    # a permanent hole in its snapshot -- until the timeout, after which it
    # completes with what it has.
    if capture.rate_limited and not _timed_out(scan, settings):
        scan.status = ScanStatus.SUBMITTED  # release the claim for a retry
        await session.commit()
        logger.info("scan %s rate limited fetching artifacts; will retry", scan.id)
        return False

    # Artifacts are best-effort: the scan completes as long as the result is in
    # hand; soft failures are logged for visibility but do not fail the scan.
    soft_errors = list(capture.errors)
    if capture.rate_limited:
        soft_errors.append("some artifacts were rate limited until the timeout")
    if capture.screenshot:
        key = _blob_key(domain.id, scan.id, "screenshot.png")
        if await _store(blob, key, capture.screenshot, "image/png", soft_errors):
            scan.screenshot_key = key
    if capture.dom is not None:
        key = _blob_key(domain.id, scan.id, "dom.html")
        if await _store(blob, key, capture.dom.encode("utf-8"), "text/html", soft_errors):
            scan.dom_key = key
    if capture.har is not None:
        key = _blob_key(domain.id, scan.id, "har.json")
        har_bytes = json.dumps(capture.har).encode("utf-8")
        if await _store(blob, key, har_bytes, "application/json", soft_errors):
            scan.har_key = key

    # DNS snapshot (NS/MX/TXT/SPF/DMARC); `collect` never raises, but stay defensive.
    try:
        scan.dns_records = await dns_records.collect(domain.url, scan.cf_scan_id)
    except Exception as exc:  # noqa: BLE001
        soft_errors.append(f"dns: {exc}")

    if soft_errors:
        logger.warning(
            "scan %s completed with partial artifacts: %s",
            scan.id,
            "; ".join(soft_errors),
        )

    result = capture.result
    highlights = providers.highlights(scan.scanner, result)
    scan.result = result
    scan.final_url = _clip(highlights["final_url"], 2048)
    scan.page_title = _clip(highlights["title"], 1024)
    scan.verdict_malicious = highlights["malicious"]
    scan.status = ScanStatus.COMPLETED
    scan.completed_at = utcnow()

    interval = domain.interval_hours or settings.default_scan_interval_hours
    domain.last_scan_at = utcnow()
    domain.next_scan_at = utcnow() + timedelta(hours=interval)
    await session.flush()

    previous = (
        await session.execute(
            select(Scan)
            .where(
                Scan.domain_id == domain.id,
                Scan.status == ScanStatus.COMPLETED,
                Scan.id < scan.id,
            )
            .order_by(Scan.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if previous is not None:
        await compute_and_store_diff(session, previous, scan)
    await session.commit()
    return True


async def _load_artifacts(blob, scan: Scan) -> ScanArtifacts:
    dom = har = screenshot = None
    if scan.dom_key and await blob.exists(scan.dom_key):
        dom = (await blob.get(scan.dom_key)).decode("utf-8", "replace")
    if scan.har_key and await blob.exists(scan.har_key):
        har = json.loads(await blob.get(scan.har_key))
    if scan.screenshot_key and await blob.exists(scan.screenshot_key):
        screenshot = await blob.get(scan.screenshot_key)
    scanner_name = scan.scanner or providers.DEFAULT_SCANNER
    return ScanArtifacts(
        result=scan.result,
        dom=dom,
        har=har,
        screenshot=screenshot,
        dns=scan.dns_records,
        scanner=scanner_name,
        highlights=(
            providers.highlights(scanner_name, scan.result) if scan.result is not None else None
        ),
    )


async def _find_diff(session, from_scan_id: int, to_scan_id: int) -> Diff | None:
    return (
        await session.execute(
            select(Diff).where(
                Diff.from_scan_id == from_scan_id, Diff.to_scan_id == to_scan_id
            )
        )
    ).scalar_one_or_none()


async def compute_and_store_diff(session, from_scan: Scan, to_scan: Scan) -> Diff:
    """Diff two completed scans and persist a Diff row (idempotent per scan pair)."""
    existing = await _find_diff(session, from_scan.id, to_scan.id)
    if existing is not None:
        return existing

    blob = get_blob_store()
    old = await _load_artifacts(blob, from_scan)
    new = await _load_artifacts(blob, to_scan)
    outcome = compute_diff(old, new)

    diff_key = None
    if outcome.screenshot_diff and outcome.summary.get("screenshot", {}).get("changed"):
        diff_key = (
            f"domains/{to_scan.domain_id}/diffs/{from_scan.id}_{to_scan.id}/screenshot_diff.png"
        )
        await blob.put(diff_key, outcome.screenshot_diff, "image/png")

    diff = Diff(
        domain_id=to_scan.domain_id,
        from_scan_id=from_scan.id,
        to_scan_id=to_scan.id,
        changed=outcome.changed,
        severity=outcome.severity,
        summary=outcome.summary,
        screenshot_diff_key=diff_key,
    )
    session.add(diff)
    try:
        await session.flush()
    except IntegrityError:
        # Another worker inserted this pair between our lookup and our flush; the
        # unique index on (from_scan_id, to_scan_id) is what makes that detectable.
        await session.rollback()
        concurrent = await _find_diff(session, from_scan.id, to_scan.id)
        if concurrent is None:  # pragma: no cover — index absent on a legacy db
            raise
        return concurrent
    return diff


async def tick(session) -> dict:
    """One scheduler/cron iteration: enqueue due rescans, submit, and finalize."""
    settings = get_settings()
    now = utcnow()
    summary = {"enqueued": 0, "submitted": 0, "finalized": 0, "pending": 0, "failed": 0}

    # 0. Reap scans wedged mid-download by a crashed or restarted worker. They
    #    would otherwise count as "in flight" forever and block step 1 for their
    #    domain, silently ending monitoring for it.
    wedged = (
        await session.execute(select(Scan).where(Scan.status == ScanStatus.FETCHING))
    ).scalars().all()
    for scan in wedged:
        if _timed_out(scan, settings):
            await _fail(session, scan, "timed out downloading artifacts")
            logger.warning("scan %s was stuck fetching; marked failed", scan.id)
            summary["failed"] += 1

    # 1. Enqueue scheduled rescans for due domains without an in-flight scan.
    due_domains = (
        await session.execute(
            select(Domain).where(
                Domain.active.is_(True),
                Domain.next_scan_at.is_not(None),
                Domain.next_scan_at <= now,
            )
        )
    ).scalars().all()
    for domain in due_domains:
        if await has_active_scan(session, domain.id):
            continue
        await create_and_queue_scan(session, domain)
        interval = domain.interval_hours or settings.default_scan_interval_hours
        domain.next_scan_at = now + timedelta(hours=interval)
        summary["enqueued"] += 1
    await session.commit()

    # 2. Submit QUEUED scans.
    queued = (
        await session.execute(
            select(Scan).where(Scan.status == ScanStatus.QUEUED).order_by(Scan.id)
        )
    ).scalars().all()
    for scan in queued:
        domain = await session.get(Domain, scan.domain_id)
        if domain is None:  # orphan row from a database without FK enforcement
            continue
        if await submit_scan(session, scan, domain):
            summary["submitted"] += 1
        elif scan.status == ScanStatus.FAILED:
            summary["failed"] += 1

    # 3. Finalize in-flight scans.
    inflight = (
        await session.execute(
            select(Scan).where(Scan.status.in_((ScanStatus.SUBMITTED, ScanStatus.FETCHING)))
        )
    ).scalars().all()
    for scan in inflight:
        domain = await session.get(Domain, scan.domain_id)
        if domain is None:
            continue
        done = await finalize_scan(session, scan, domain)
        if done and scan.status == ScanStatus.COMPLETED:
            summary["finalized"] += 1
        elif scan.status == ScanStatus.FAILED:
            summary["failed"] += 1
        else:
            summary["pending"] += 1

    await session.commit()
    return summary


async def run_scan_now(scan_id: int) -> None:
    """Drive a single scan to completion (fire-and-forget for on-demand scans)."""
    settings = get_settings()

    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        domain = await session.get(Domain, scan.domain_id)
        if domain is None:
            return
        if scan.status == ScanStatus.QUEUED:
            await submit_scan(session, scan, domain)
            await session.commit()
        if scan.status == ScanStatus.FAILED:
            return

    deadline = time.monotonic() + settings.scan_poll_timeout_seconds
    while time.monotonic() < deadline:
        async with SessionLocal() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None or scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED):
                return
            domain = await session.get(Domain, scan.domain_id)
            if domain is None:
                return
            await finalize_scan(session, scan, domain)
            await session.commit()
            if scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED):
                return
        await asyncio.sleep(settings.scan_poll_interval_seconds)
