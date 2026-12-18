"""Regression tests for bugs found in the codebase audit.

Each test pins one previously-broken behaviour. They are grouped by the area
they guard rather than by endpoint, and every one of them failed before the
corresponding fix.
"""

import asyncio
from datetime import timedelta

import pytest


def _ingest(client, url, **kwargs):
    body = {"url": url, "scan_now": False, **kwargs}
    resp = client.post("/api/domains", json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _scan_once(client, domain_id):
    client.post(f"/api/domains/{domain_id}/scan")
    client.post("/api/cron/tick")


# --------------------------------------------------------------- static files


def test_spa_route_rejects_encoded_path_traversal(tmp_path):
    """``/..%2F..%2F.env`` must not escape the SPA directory.

    Starlette does not normalize percent-encoded segments in a ``:path`` param,
    so the handler receives a literal ``../../.env`` and has to containment-check
    the resolved path itself.
    """
    from app.config import get_settings
    from app.main import create_app
    from fastapi.testclient import TestClient

    spa = tmp_path / "static"
    spa.mkdir()
    (spa / "index.html").write_text("<html>spa</html>")
    (spa / "app.js").write_text("console.log(1)")
    (tmp_path / "secret.env").write_text("CF_API_TOKEN=super-secret")

    settings = get_settings()
    previous = settings.static_dir
    settings.static_dir = str(spa)
    try:
        with TestClient(create_app()) as client:
            for attack in (
                "/..%2Fsecret.env",
                "/%2e%2e/secret.env",
                "/..%2F..%2Fsecret.env",
                "/foo/..%2F..%2Fsecret.env",
                "/%2e%2e%2fsecret.env",
            ):
                resp = client.get(attack)
                assert "super-secret" not in resp.text, attack

            # Real assets are still served, and unknown paths still reach the SPA.
            assert client.get("/app.js").text == "console.log(1)"
            assert "spa" in client.get("/domains/1").text
    finally:
        settings.static_dir = previous


# ----------------------------------------------------------------- scheduling


def test_domain_is_scheduled_even_without_an_initial_scan(client):
    """A domain added with scan_now=false must still get a next_scan_at.

    It was only ever set by a *successful* scan, so such a domain was never
    picked up by the scheduler and was silently never monitored.
    """
    detail = _ingest(client, "unscanned.test", severity="high")
    assert detail["next_scan_at"] is not None

    _make_due(client, detail["id"])
    summary = client.post("/api/cron/tick").json()
    assert summary["enqueued"] == 1

    scans = client.get(f"/api/domains/{detail['id']}").json()["scans"]
    assert len(scans) == 1


def test_domain_still_scheduled_after_a_failed_first_scan(client, monkeypatch):
    """A domain whose first scan fails must still be retried later."""
    from app.services.cloudflare import FakeCloudflareClient

    async def boom(self, url, resolutions, **kwargs):
        raise RuntimeError("submit boom")

    monkeypatch.setattr(FakeCloudflareClient, "create_scan", boom)
    detail = _ingest(client, "failfirst.test", severity="high", scan_now=True)
    client.post("/api/cron/tick")

    after = client.get(f"/api/domains/{detail['id']}").json()
    assert after["scans"][0]["status"] == "FAILED"
    assert after["next_scan_at"] is not None

    monkeypatch.undo()
    _make_due(client, detail["id"])
    assert client.post("/api/cron/tick").json()["enqueued"] == 1


def _make_due(client, domain_id):
    """Backdate next_scan_at so the next tick considers the domain due."""
    from app.db import SessionLocal
    from app.models import Domain, utcnow

    async def _run():
        async with SessionLocal() as session:
            domain = await session.get(Domain, domain_id)
            domain.next_scan_at = utcnow() - timedelta(minutes=1)
            await session.commit()

    asyncio.run(_run())


def test_raising_severity_rebases_the_schedule(client):
    """Raising severity shortens the cadence, so it must take effect now
    rather than after the previously scheduled (far future) run."""
    detail = _ingest(client, "interval.test", severity="low")
    before = detail["next_scan_at"]
    updated = client.patch(
        f"/api/domains/{detail['id']}", json={"severity": "high"}
    ).json()
    assert updated["next_scan_at"] < before


# ---------------------------------------------------------------- concurrency


def test_repeated_scan_requests_do_not_queue_duplicates(client):
    """Clicking "Scan now" repeatedly must not pile up in-flight scans."""
    detail = _ingest(client, "flood.test")
    for _ in range(5):
        assert client.post(f"/api/domains/{detail['id']}/scan").status_code == 202

    scans = client.get(f"/api/domains/{detail['id']}").json()["scans"]
    assert len(scans) == 1

    # Once the first one finishes, a new scan is allowed again.
    client.post("/api/cron/tick")
    client.post(f"/api/domains/{detail['id']}/scan")
    assert len(client.get(f"/api/domains/{detail['id']}").json()["scans"]) == 2


@pytest.mark.asyncio
async def test_concurrent_drivers_submit_a_scan_only_once():
    """The scheduler tick and the on-demand task both drive the same rows.

    Without an atomic status claim a single scan row is submitted to Cloudflare
    twice: double quota, and the second cf_scan_id orphans the first.
    """
    from app.db import SessionLocal, init_db
    from app.models import Domain, Scan, ScanStatus
    from app.services import cloudflare, scanner

    await init_db()
    calls: list[str] = []
    original = cloudflare.FakeCloudflareClient.create_scan

    async def counting_create(self, url, resolutions, **kwargs):
        calls.append(url)
        await asyncio.sleep(0.02)  # widen the window a real network call has
        return await original(self, url, resolutions, **kwargs)

    cloudflare.FakeCloudflareClient.create_scan = counting_create
    try:
        async with SessionLocal() as session:
            domain = Domain(url="https://claimed.test", interval_hours=24.0, active=True)
            session.add(domain)
            await session.flush()
            scan = await scanner.create_and_queue_scan(session, domain)
            await session.commit()
            scan_id = scan.id

        async def drive_tick():
            async with SessionLocal() as session:
                return await scanner.tick(session)

        await asyncio.gather(
            scanner.run_scan_now(scan_id),
            drive_tick(),
            drive_tick(),
            return_exceptions=True,
        )

        async with SessionLocal() as session:
            scan = await session.get(Scan, scan_id)
            assert scan.status is ScanStatus.COMPLETED, scan.error
        assert calls.count("https://claimed.test") == 1
    finally:
        cloudflare.FakeCloudflareClient.create_scan = original


@pytest.mark.asyncio
async def test_rate_limited_scan_fails_instead_of_wedging_its_domain():
    """A permanently rate-limited scan must reach a terminal state.

    An in-flight scan blocks every future rescan of its domain, so "retry
    forever" silently ends monitoring for that domain.
    """
    from app.config import get_settings
    from app.db import SessionLocal, init_db
    from app.models import Domain, Scan, ScanStatus, utcnow
    from app.services import cloudflare, scanner
    from app.services.cloudflare import CloudflareRateLimited

    await init_db()
    original = cloudflare.FakeCloudflareClient.get_result

    async def always_rate_limited(self, scan_id):
        raise CloudflareRateLimited()

    cloudflare.FakeCloudflareClient.get_result = always_rate_limited
    try:
        timeout = get_settings().scan_poll_timeout_seconds
        async with SessionLocal() as session:
            domain = Domain(url="https://throttled.test", interval_hours=24.0, active=True)
            session.add(domain)
            await session.flush()
            scan = Scan(
                domain_id=domain.id,
                status=ScanStatus.SUBMITTED,
                cf_scan_id="cf-123",
                submitted_at=utcnow() - timedelta(seconds=timeout * 2),
            )
            session.add(scan)
            await session.commit()
            scan_id = scan.id

        async with SessionLocal() as session:
            await scanner.tick(session)

        async with SessionLocal() as session:
            scan = await session.get(Scan, scan_id)
            assert scan.status is ScanStatus.FAILED
            assert "rate limited" in (scan.error or "")
    finally:
        cloudflare.FakeCloudflareClient.get_result = original


@pytest.mark.asyncio
async def test_scan_stuck_fetching_is_reaped():
    """A worker killed mid-download leaves FETCHING behind; it must not persist."""
    from app.config import get_settings
    from app.db import SessionLocal, init_db
    from app.models import Domain, Scan, ScanStatus, utcnow
    from app.services import scanner

    await init_db()
    timeout = get_settings().scan_poll_timeout_seconds
    async with SessionLocal() as session:
        domain = Domain(url="https://wedged.test", interval_hours=24.0, active=True)
        session.add(domain)
        await session.flush()
        scan = Scan(
            domain_id=domain.id,
            status=ScanStatus.FETCHING,
            cf_scan_id="cf-stuck",
            submitted_at=utcnow() - timedelta(seconds=timeout * 2),
        )
        session.add(scan)
        await session.commit()
        scan_id = scan.id

    async with SessionLocal() as session:
        await scanner.tick(session)

    async with SessionLocal() as session:
        scan = await session.get(Scan, scan_id)
        assert scan.status is ScanStatus.FAILED


# -------------------------------------------------------------------- storage


def test_delete_domain_removes_diffs_and_artifacts(client):
    """SQLite ignores ON DELETE CASCADE unless foreign_keys is on."""
    import pathlib

    from app.config import get_settings

    detail = _ingest(client, "cascade.test")
    domain_id = detail["id"]
    _scan_once(client, domain_id)
    _scan_once(client, domain_id)

    assert len(client.get(f"/api/domains/{domain_id}/diffs").json()) == 1
    diff_id = client.get(f"/api/domains/{domain_id}/diffs").json()[0]["id"]

    blob_dir = pathlib.Path(get_settings().blob_local_dir) / "domains" / str(domain_id)
    assert any(p.is_file() for p in blob_dir.rglob("*"))

    assert client.delete(f"/api/domains/{domain_id}").status_code == 204

    assert client.get(f"/api/domains/{domain_id}/diffs").json() == []
    assert client.get(f"/api/diffs/{diff_id}").status_code == 404
    assert not blob_dir.exists() or not any(p.is_file() for p in blob_dir.rglob("*"))


def test_missing_blob_returns_404_not_500(client):
    """The database can outlive its blob store; that is a 404, not a crash."""
    import pathlib

    from app.config import get_settings

    detail = _ingest(client, "lostblob.test")
    _scan_once(client, detail["id"])
    scan = client.get(f"/api/domains/{detail['id']}").json()["scans"][0]
    assert scan["has_screenshot"]

    blob_root = pathlib.Path(get_settings().blob_local_dir)
    for path in blob_root.rglob("screenshot.png"):
        path.unlink()

    assert client.get(f"/api/scans/{scan['id']}/screenshot").status_code == 404


# ---------------------------------------------------------------------- diffs


def test_diff_rejects_reversed_scan_bounds(client):
    detail = _ingest(client, "ordering.test")
    _scan_once(client, detail["id"])
    _scan_once(client, detail["id"])
    completed = sorted(
        (s for s in client.get(f"/api/domains/{detail['id']}").json()["scans"]
         if s["status"] == "COMPLETED"),
        key=lambda s: s["id"],
    )
    older, newer = completed[0]["id"], completed[1]["id"]

    reversed_resp = client.post(
        f"/api/domains/{detail['id']}/diff",
        params={"from_scan": newer, "to_scan": older},
    )
    assert reversed_resp.status_code == 400

    same = client.post(
        f"/api/domains/{detail['id']}/diff",
        params={"from_scan": older, "to_scan": older},
    )
    assert same.status_code == 400

    forward = client.post(
        f"/api/domains/{detail['id']}/diff",
        params={"from_scan": older, "to_scan": newer},
    )
    assert forward.status_code == 200


def test_result_diff_reports_no_change_when_a_result_is_missing():
    """A missing result on either side is 'no comparison', not a change.

    Comparing against an empty result made every field look newly-appeared and
    raised a medium-severity 'final_url_changed' alert on the first scan.
    """
    from app.services.differ import ScanArtifacts, compute_diff, diff_result

    result = {"page": {"title": "Home", "url": "https://example.test/"}}

    assert diff_result(None, result) == {"available": False, "changed": False}
    assert diff_result(result, None) == {"available": False, "changed": False}

    outcome = compute_diff(ScanArtifacts(result=None), ScanArtifacts(result=result))
    assert outcome.changed is False
    assert outcome.severity == "none"
    assert outcome.summary["signals"] == []


def test_duplicate_diff_pairs_are_rejected_by_the_database(client):
    """The unique index is what makes concurrent finalizers safe."""
    import asyncio as _asyncio

    from sqlalchemy.exc import IntegrityError

    from app.db import SessionLocal
    from app.models import Diff

    detail = _ingest(client, "uniquediff.test")
    _scan_once(client, detail["id"])
    _scan_once(client, detail["id"])
    existing = client.get(f"/api/domains/{detail['id']}/diffs").json()[0]

    async def _insert_duplicate():
        async with SessionLocal() as session:
            session.add(
                Diff(
                    domain_id=existing["domain_id"],
                    from_scan_id=existing["from_scan_id"],
                    to_scan_id=existing["to_scan_id"],
                    changed=False,
                    severity="none",
                    summary={},
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()

    _asyncio.run(_insert_duplicate())


# ----------------------------------------------------------------------- dns


def test_hostname_strips_port_and_userinfo():
    """netloc keeps :port and user:pw@, neither of which resolves."""
    from app.services.dns_records import _hostname

    assert _hostname("https://example.com:8443/path") == "example.com"
    assert _hostname("https://user:pw@example.com/path") == "example.com"
    assert _hostname("example.com") == "example.com"
    assert _hostname("example.com/path") == "example.com"
    assert _hostname("HTTPS://Example.COM.") == "example.com"
