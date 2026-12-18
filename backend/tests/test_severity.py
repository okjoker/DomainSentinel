"""Domain severity drives the scan cadence: high daily, medium weekly, low monthly."""

import asyncio
from datetime import datetime, timedelta
from typing import get_args

import pytest

# Pinned here rather than read from the app, so a wrong mapping fails the suite.
EXPECTED_HOURS = {"high": 24.0, "medium": 168.0, "low": 720.0}

SLACK = timedelta(minutes=1)


def _ingest(client, url, **kwargs):
    body = {"url": url, "scan_now": False, **kwargs}
    resp = client.post("/api/domains", json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _patch(client, domain_id, body):
    resp = client.patch(f"/api/domains/{domain_id}", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _now() -> datetime:
    from app.models import utcnow

    return utcnow()


def _at(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _make_due(domain_id):
    """Backdate next_scan_at so the next tick considers the domain due."""
    from app.db import SessionLocal
    from app.models import Domain, utcnow

    async def _run():
        async with SessionLocal() as session:
            domain = await session.get(Domain, domain_id)
            domain.next_scan_at = utcnow() - timedelta(minutes=1)
            await session.commit()

    asyncio.run(_run())


# -------------------------------------------------------------------- mapping


def test_severity_mapping_is_daily_weekly_monthly():
    from app.models import (
        SEVERITY_INTERVAL_HOURS,
        DomainSeverity,
        interval_for_severity,
        severity_for_interval,
    )

    assert set(get_args(DomainSeverity)) == set(SEVERITY_INTERVAL_HOURS)
    assert {s: interval_for_severity(s) for s in SEVERITY_INTERVAL_HOURS} == EXPECTED_HOURS
    for hours, expected in (
        (None, "high"),
        (1, "high"),
        (24, "high"),
        (24.5, "medium"),
        (168, "medium"),
        (169, "low"),
        (720, "low"),
        (10_000, "low"),
    ):
        assert severity_for_interval(hours) == expected, hours


# --------------------------------------------------------------------- create


@pytest.mark.parametrize("severity", ["high", "medium", "low"])
def test_severity_sets_the_cadence_on_create(client, severity):
    start = _now()
    detail = _ingest(client, f"create-{severity}.test", severity=severity)

    hours = EXPECTED_HOURS[severity]
    assert detail["severity"] == severity
    assert detail["interval_hours"] == hours
    assert abs(_at(detail["next_scan_at"]) - (start + timedelta(hours=hours))) < SLACK


def test_severity_defaults_to_medium(client):
    start = _now()
    detail = _ingest(client, "default-severity.test")

    assert detail["severity"] == "medium"
    assert detail["interval_hours"] == 168
    assert abs(_at(detail["next_scan_at"]) - (start + timedelta(hours=168))) < SLACK


@pytest.mark.parametrize("bad", ["critical", "HIGH", "", 3])
def test_invalid_severity_is_rejected(client, bad):
    resp = client.post(
        "/api/domains", json={"url": "badseverity.test", "scan_now": False, "severity": bad}
    )
    assert resp.status_code == 422

    detail = _ingest(client, "badseverity-patch.test", severity="low")
    resp = client.patch(f"/api/domains/{detail['id']}", json={"severity": bad})
    assert resp.status_code == 422
    assert client.get(f"/api/domains/{detail['id']}").json()["severity"] == "low"


def test_interval_hours_is_no_longer_accepted(client):
    """Severity is the only way to set the cadence; the old field is a 422, not ignored."""
    for body in (
        {"url": "legacy-body.test", "scan_now": False, "interval_hours": 1},
        {"url": "legacy-body.test", "scan_now": False, "severity": "high", "interval_hours": 24},
    ):
        assert client.post("/api/domains", json=body).status_code == 422

    detail = _ingest(client, "legacy-patch.test", severity="low")
    for body in ({"interval_hours": 1}, {"severity": "high", "interval_hours": 24}):
        resp = client.patch(f"/api/domains/{detail['id']}", json=body)
        assert resp.status_code == 422

    after = client.get(f"/api/domains/{detail['id']}").json()
    assert after["severity"] == "low"
    assert after["interval_hours"] == 720
    assert after["next_scan_at"] == detail["next_scan_at"]


# ---------------------------------------------------------------------- patch


def test_raising_severity_moves_the_next_scan_earlier(client):
    detail = _ingest(client, "raise.test", severity="low")
    start = _now()
    updated = _patch(client, detail["id"], {"severity": "high"})

    assert updated["severity"] == "high"
    assert updated["interval_hours"] == 24
    assert _at(updated["next_scan_at"]) < _at(detail["next_scan_at"])
    # Never scanned, so the re-based run is a day from now.
    assert abs(_at(updated["next_scan_at"]) - (start + timedelta(hours=24))) < SLACK


def test_severity_change_rebases_from_the_last_scan(client):
    detail = _ingest(client, "rebase.test", severity="high")
    client.post(f"/api/domains/{detail['id']}/scan")
    client.post("/api/cron/tick")
    scanned = client.get(f"/api/domains/{detail['id']}").json()
    assert scanned["last_scan_at"] is not None

    updated = _patch(client, detail["id"], {"severity": "low"})

    assert updated["interval_hours"] == 720
    assert _at(updated["next_scan_at"]) == _at(scanned["last_scan_at"]) + timedelta(hours=720)


def test_patch_without_a_severity_change_keeps_the_schedule(client):
    detail = _ingest(client, "steady.test", severity="medium")

    for body in ({"label": "renamed"}, {"severity": "medium"}, {"active": True}):
        updated = _patch(client, detail["id"], body)
        assert updated["severity"] == "medium"
        assert updated["interval_hours"] == 168
        assert updated["next_scan_at"] == detail["next_scan_at"], body


# ------------------------------------------------------------------ scheduler


@pytest.mark.parametrize("severity", ["high", "medium", "low"])
def test_scheduled_scan_reschedules_by_severity(client, severity):
    detail = _ingest(client, f"cadence-{severity}.test", severity=severity)
    _make_due(detail["id"])

    start = _now()
    assert client.post("/api/cron/tick").status_code == 200

    # One tick enqueues, submits and finalizes (the fake scanner is instant).
    after = client.get(f"/api/domains/{detail['id']}").json()
    assert [s["status"] for s in after["scans"]] == ["COMPLETED"]
    assert after["last_scan_at"] is not None
    expected = start + timedelta(hours=EXPECTED_HOURS[severity])
    assert abs(_at(after["next_scan_at"]) - expected) < SLACK


# ------------------------------------------------------------------ responses


def test_domain_list_includes_severity(client):
    ids = {
        severity: _ingest(client, f"list-{severity}.test", severity=severity)["id"]
        for severity in EXPECTED_HOURS
    }

    listed = {d["id"]: d for d in client.get("/api/domains").json()}
    for severity, domain_id in ids.items():
        assert listed[domain_id]["severity"] == severity
        assert listed[domain_id]["interval_hours"] == EXPECTED_HOURS[severity]
        assert client.get(f"/api/domains/{domain_id}").json()["severity"] == severity


def test_row_without_a_severity_falls_back_to_its_interval():
    """An older revision inserting mid rolling deploy leaves severity NULL."""
    from app.models import Domain, utcnow
    from app.schemas import domain_to_out

    for hours, expected in ((24.0, "high"), (100.0, "medium"), (1000.0, "low")):
        legacy = Domain(
            id=1,
            url="https://legacy.test",
            label=None,
            active=True,
            severity=None,
            interval_hours=hours,
            created_at=utcnow(),
        )
        out = domain_to_out(legacy)
        assert out.severity == expected
        assert out.interval_hours == hours  # reported as scheduled, not rewritten


# ------------------------------------------------------------------ migration


_LEGACY_DOMAINS_DDL = """
CREATE TABLE domains (
    id INTEGER NOT NULL PRIMARY KEY,
    url VARCHAR(2048) NOT NULL,
    label VARCHAR(255),
    active BOOLEAN NOT NULL,
    interval_hours FLOAT NOT NULL,
    created_at DATETIME NOT NULL,
    last_scan_at DATETIME,
    next_scan_at DATETIME
)
"""


def test_migration_backfills_severity_on_a_legacy_table(tmp_path):
    from sqlalchemy import create_engine, inspect, text

    from app.db import _apply_column_migrations, _backfill_domain_severity

    engine = create_engine(f"sqlite:///{(tmp_path / 'legacy.db').as_posix()}")
    insert = text(
        "INSERT INTO domains (id, url, active, interval_hours, created_at)"
        " VALUES (:id, :url, 1, :hours, '2026-01-01 00:00:00')"
    )
    select_all = text("SELECT id, severity, interval_hours FROM domains ORDER BY id")
    try:
        with engine.begin() as conn:
            conn.execute(text(_LEGACY_DOMAINS_DDL))
            conn.execute(
                insert,
                [
                    {"id": 1, "url": "https://daily.test", "hours": 24.0},
                    {"id": 2, "url": "https://every-100h.test", "hours": 100.0},
                    {"id": 3, "url": "https://every-1000h.test", "hours": 1000.0},
                ],
            )

        with engine.begin() as conn:
            _apply_column_migrations(conn)

        assert "severity" in {c["name"] for c in inspect(engine).get_columns("domains")}
        with engine.connect() as conn:
            rows = [tuple(r) for r in conn.execute(select_all)]
        assert rows == [(1, "high", 24.0), (2, "medium", 168.0), (3, "low", 720.0)]

        # Once the column exists the migration leaves rows alone (here, a domain
        # re-tagged since), and the backfill only ever fills in missing tags.
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE domains SET severity = 'low', interval_hours = 720 WHERE id = 1")
            )
            conn.execute(insert, {"id": 4, "url": "https://untagged.test", "hours": 50.0})
            _apply_column_migrations(conn)
            _backfill_domain_severity(conn)

        with engine.connect() as conn:
            rows = [tuple(r) for r in conn.execute(select_all)]
        assert rows == [
            (1, "low", 720.0),
            (2, "medium", 168.0),
            (3, "low", 720.0),
            (4, "medium", 168.0),
        ]
    finally:
        engine.dispose()
