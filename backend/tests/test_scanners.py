"""Per-domain scanner choice (Cloudflare / Site-Shot / GTI) and Cloudflare visibility."""

import base64
import json
import logging
from typing import get_args

import httpx
import pytest
import respx

from app.services import gti, providers, siteshot
from app.services.provider_base import ScannerRateLimited, ScanNotReady, ScanRequest

DNS_SIGNALS = {"nameservers_changed", "mx_changed", "spf_changed", "dmarc_changed", "txt_records_changed"}


def _ingest(client, url, **kwargs):
    body = {"url": url, "scan_now": False, **kwargs}
    resp = client.post("/api/domains", json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()


def _patch(client, domain_id, body):
    resp = client.patch(f"/api/domains/{domain_id}", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _scan_once(client, domain_id):
    assert client.post(f"/api/domains/{domain_id}/scan").status_code == 202
    summary = client.post("/api/cron/tick").json()
    assert summary["failed"] == 0, summary


def _scans(client, domain_id):
    return sorted(client.get(f"/api/domains/{domain_id}").json()["scans"], key=lambda s: s["id"])


def _latest_summary(client, domain_id):
    return client.get(f"/api/domains/{domain_id}/diff/latest").json()["summary"]


@pytest.fixture()
def real_cloudflare_only():
    """Cloudflare configured for real; Site-Shot and GTI have no keys."""
    from app.config import get_settings

    settings = get_settings()
    fields = ("cf_fake", "cf_api_token", "cf_account_id", "siteshot_api_key", "gti_api_key")
    saved = {name: getattr(settings, name) for name in fields}
    settings.cf_fake = False
    settings.cf_api_token = "token"
    settings.cf_account_id = "account"
    settings.siteshot_api_key = ""
    settings.gti_api_key = ""
    try:
        yield settings
    finally:
        for name, value in saved.items():
            setattr(settings, name, value)


# ------------------------------------------------------------------- registry


def test_scanner_names_match_the_registry():
    from app.schemas import ScannerName

    assert set(get_args(ScannerName)) == set(providers.SCANNERS)
    assert providers.DEFAULT_SCANNER == "cloudflare"


def test_scanner_modes(real_cloudflare_only):
    settings = real_cloudflare_only
    assert providers.scanner_mode("cloudflare") == "real"
    assert providers.scanner_mode("siteshot") == "unconfigured"
    assert providers.scanner_mode("gti") == "unconfigured"

    settings.gti_api_key = "key"
    assert providers.scanner_mode("gti") == "real"

    # CF_FAKE is the offline switch: everything synthetic, keys or not.
    settings.cf_fake = True
    assert {providers.scanner_mode(name) for name in providers.SCANNERS} == {"fake"}

    # Zero-config demo (no Cloudflare credentials): unkeyed scanners are synthetic.
    settings.cf_fake = False
    settings.cf_api_token = ""
    assert providers.scanner_mode("cloudflare") == "fake"
    assert providers.scanner_mode("siteshot") == "fake"
    assert providers.scanner_mode("gti") == "real"


def test_info_lists_the_scanners(client):
    info = client.get("/api/info").json()
    by_name = {s["name"]: s for s in info["scanners"]}
    assert set(by_name) == {"cloudflare", "siteshot", "gti"}
    assert {s["mode"] for s in by_name.values()} == {"fake"}  # CF_FAKE=true in tests
    assert by_name["cloudflare"]["supports_visibility"] is True
    assert by_name["siteshot"]["supports_visibility"] is False
    assert by_name["gti"]["supports_visibility"] is False
    assert by_name["gti"]["note"]  # submissions are public: the UI must say so
    assert info["default_scanner"] == "cloudflare"
    assert info["default_visibility"] == "private"


# ------------------------------------------------------------ domain settings


def test_new_domains_default_to_cloudflare_and_private(client):
    detail = _ingest(client, "defaults.test")
    assert detail["scanner"] == "cloudflare"
    assert detail["visibility"] == "private"  # CF_VISIBILITY defaults to Unlisted


@pytest.mark.parametrize(
    "body", [{"scanner": "urlscan"}, {"scanner": "GTI"}, {"visibility": "secret"}]
)
def test_invalid_scanner_settings_are_rejected(client, body):
    resp = client.post("/api/domains", json={"url": "bad.test", "scan_now": False, **body})
    assert resp.status_code == 422, resp.text


def test_unconfigured_scanner_is_refused(client, real_cloudflare_only):
    resp = client.post(
        "/api/domains", json={"url": "nokey.test", "scanner": "gti", "scan_now": False}
    )
    assert resp.status_code == 400
    assert "GTI_API_KEY" in resp.json()["detail"]

    domain = _ingest(client, "nokey-patch.test")  # Cloudflare; never scanned here
    resp = client.patch(
        f"/api/domains/{domain['id']}", json={"scanner": "siteshot", "label": "renamed"}
    )
    assert resp.status_code == 400
    assert "SITESHOT_API_KEY" in resp.json()["detail"]
    # A refused request changes nothing.
    assert client.get(f"/api/domains/{domain['id']}").json()["label"] is None

    modes = {s["name"]: s["mode"] for s in client.get("/api/info").json()["scanners"]}
    assert modes == {"cloudflare": "real", "siteshot": "unconfigured", "gti": "unconfigured"}


def test_legacy_domain_without_settings_reads_as_cloudflare_and_default_visibility():
    from app.models import Domain, utcnow
    from app.schemas import domain_to_out

    legacy = Domain(
        id=1,
        url="https://legacy.test",
        active=True,
        severity="high",
        interval_hours=24.0,
        created_at=utcnow(),
        scanner=None,
        visibility=None,
    )
    out = domain_to_out(legacy)
    assert (out.scanner, out.visibility) == ("cloudflare", "private")


# ---------------------------------------------------------- scans per scanner


def test_siteshot_domain_captures_a_screenshot_and_dom(client):
    domain = _ingest(client, "siteshot.test", scanner="siteshot")
    _scan_once(client, domain["id"])
    [scan] = _scans(client, domain["id"])
    assert scan["status"] == "COMPLETED"
    assert scan["scanner"] == "siteshot"
    assert scan["has_screenshot"] and scan["has_dom"] and not scan["has_har"]
    assert scan["page_title"].startswith("siteshot.test")  # parsed from the HTML
    assert scan["verdict_malicious"] is None  # Site-Shot does not judge pages
    assert scan["visibility"] is None  # only Cloudflare has the option
    assert scan["verdict_summary"] == "HTTP 200"
    shot = client.get(f"/api/scans/{scan['id']}/screenshot")
    assert shot.headers["content-type"] == "image/png"


def test_gti_domain_records_a_verdict_and_diffs_it(client):
    domain = _ingest(client, "gti.test", scanner="gti")
    _scan_once(client, domain["id"])
    _scan_once(client, domain["id"])
    first, second = _scans(client, domain["id"])
    assert second["status"] == "COMPLETED"
    assert second["scanner"] == "gti"
    assert not (second["has_screenshot"] or second["has_dom"] or second["has_har"])
    assert second["verdict_malicious"] in (True, False)
    assert "engines flagged" in second["verdict_summary"]
    assert len(second["cf_scan_id"]) > 64  # GTI analysis ids outgrow Cloudflare uuids

    summary = _latest_summary(client, domain["id"])
    assert summary["scanner_change"] is None
    assert summary["result"]["available"] is True
    assert summary["screenshot"]["available"] is False  # GTI has no screenshot
    assert summary["dns"]["available"] is True


def test_cloudflare_visibility_is_sent_per_domain(client, monkeypatch):
    from app.services.cloudflare import FakeCloudflareClient

    sent = []
    original = FakeCloudflareClient.create_scan

    async def spy(self, url, resolutions, visibility=None):
        sent.append(visibility)
        return await original(self, url, resolutions, visibility=visibility)

    monkeypatch.setattr(FakeCloudflareClient, "create_scan", spy)

    domain = _ingest(client, "public.test", visibility="public")
    assert domain["visibility"] == "public"
    _scan_once(client, domain["id"])
    assert _patch(client, domain["id"], {"visibility": "private"})["visibility"] == "private"
    _scan_once(client, domain["id"])

    assert sent == ["Public", "Unlisted"]
    first, second = _scans(client, domain["id"])
    assert (first["visibility"], second["visibility"]) == ("public", "private")


def test_a_queued_scan_follows_a_scanner_change(client):
    # Autostart is off in tests, so the initial scan waits in QUEUED.
    domain = _ingest(client, "queued-switch.test", scan_now=True)
    [queued] = _scans(client, domain["id"])
    assert (queued["status"], queued["scanner"]) == ("QUEUED", "cloudflare")

    _patch(client, domain["id"], {"scanner": "gti"})
    client.post("/api/cron/tick")

    [scan] = _scans(client, domain["id"])
    assert (scan["status"], scan["scanner"]) == ("COMPLETED", "gti")
    assert scan["visibility"] is None


def test_switching_scanner_compares_dns_only_until_the_next_scan(client):
    domain = _ingest(client, "switch.test")
    _scan_once(client, domain["id"])
    _patch(client, domain["id"], {"scanner": "siteshot"})
    _scan_once(client, domain["id"])

    summary = _latest_summary(client, domain["id"])
    assert summary["scanner_change"] == {"from": "cloudflare", "to": "siteshot"}
    for dimension in ("screenshot", "dom", "har", "result"):
        assert summary[dimension] == {
            "available": False,
            "changed": False,
            "reason": "scanner_changed",
        }
    assert summary["dns"]["available"] is True
    assert set(summary["signals"]) <= DNS_SIGNALS

    # The next Site-Shot scan is compared with this one in full.
    _scan_once(client, domain["id"])
    summary = _latest_summary(client, domain["id"])
    assert summary["scanner_change"] is None
    assert summary["screenshot"]["available"] is True
    assert summary["dom"]["available"] is True


def test_a_rate_limited_capture_is_retried(client, monkeypatch):
    from app.services.siteshot import FakeSiteshotClient, SiteshotRateLimited

    original = FakeSiteshotClient.capture
    calls = []

    async def busy_once(self, url, resolution="desktop"):
        calls.append(url)
        if len(calls) == 1:
            raise SiteshotRateLimited()
        return await original(self, url, resolution)

    monkeypatch.setattr(FakeSiteshotClient, "capture", busy_once)
    domain = _ingest(client, "busy.test", scanner="siteshot")
    client.post(f"/api/domains/{domain['id']}/scan")

    first = client.post("/api/cron/tick").json()
    assert (first["pending"], first["failed"]) == (1, 0)
    second = client.post("/api/cron/tick").json()
    assert second["finalized"] == 1
    assert len(calls) == 2


# ---------------------------------------------------------------------- differ


def _dns(ns):
    return {"available": True, "zone": "x.test", "ns": ns, "mx": [], "txt": [], "spf": [], "dmarc": []}


def test_compute_diff_across_scanners_compares_dns_only():
    from app.services.differ import ScanArtifacts, compute_diff

    old = ScanArtifacts(
        result={"verdicts": {"overall": {"malicious": False}}},
        dom="<p>before</p>",
        dns=_dns(["ns1.a.test"]),
        scanner="cloudflare",
    )
    new = ScanArtifacts(
        result={"report": {}},
        highlights={"final_url": None, "title": None, "malicious": True, "categories": ["phishing"],
                    "technologies": [], "domains": [], "ips": []},
        dom="<p>after</p>",
        dns=_dns(["ns1.b.test"]),
        scanner="gti",
    )
    outcome = compute_diff(old, new)
    assert outcome.summary["scanner_change"] == {"from": "cloudflare", "to": "gti"}
    assert outcome.summary["dom"]["reason"] == "scanner_changed"
    assert outcome.summary["signals"] == ["nameservers_changed"]  # not the verdict "flip"
    assert outcome.severity == "high"
    assert outcome.screenshot_diff is None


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

_LEGACY_SCANS_DDL = """
CREATE TABLE scans (
    id INTEGER NOT NULL PRIMARY KEY,
    domain_id INTEGER NOT NULL,
    status VARCHAR(9) NOT NULL,
    cf_scan_id VARCHAR(64),
    created_at DATETIME NOT NULL
)
"""


def test_migration_adds_scanner_columns_to_legacy_tables(tmp_path):
    from sqlalchemy import create_engine, text

    from app.db import _apply_column_migrations

    engine = create_engine(f"sqlite:///{(tmp_path / 'legacy.db').as_posix()}")
    try:
        with engine.begin() as conn:
            conn.execute(text(_LEGACY_DOMAINS_DDL))
            conn.execute(text(_LEGACY_SCANS_DDL))
            conn.execute(
                text(
                    "INSERT INTO domains (id, url, active, interval_hours, created_at)"
                    " VALUES (1, 'https://legacy.test', 1, 24.0, '2026-01-01 00:00:00')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO scans (id, domain_id, status, cf_scan_id, created_at)"
                    " VALUES (1, 1, 'COMPLETED', 'abc', '2026-01-01 00:00:00')"
                )
            )

        with engine.begin() as conn:
            _apply_column_migrations(conn)

        with engine.connect() as conn:
            for table in ("domains", "scans"):
                row = conn.execute(text(f"SELECT scanner, visibility FROM {table}")).one()
                assert tuple(row) == ("cloudflare", None), table
    finally:
        engine.dispose()


# ------------------------------------------------------------------ Cloudflare


async def test_cloudflare_provider_maps_visibility():
    from app.services.cloudflare import CloudflareProvider

    seen = []

    class Client:
        async def create_scan(self, url, resolutions, visibility=None):
            seen.append(visibility)
            return "scan-id"

    provider = CloudflareProvider(Client())
    for visibility in ("public", "private", None):
        await provider.submit(ScanRequest(url="https://x.test", visibility=visibility))
    assert seen == ["Public", "Unlisted", None]  # None: the client's CF_VISIBILITY default


@respx.mock
async def test_cloudflare_create_scan_sends_visibility():
    from app.services.cloudflare import CloudflareClient

    route = respx.post(
        "https://api.cloudflare.com/client/v4/accounts/acc/urlscanner/v2/scan"
    ).mock(return_value=httpx.Response(200, json={"uuid": "u"}))
    client = CloudflareClient(
        api_token="t",
        account_id="acc",
        api_base="https://api.cloudflare.com/client/v4",
        visibility="Unlisted",
    )
    await client.create_scan("https://example.com", ["desktop"], visibility="Public")
    assert json.loads(route.calls.last.request.content)["visibility"] == "Public"
    await client.create_scan("https://example.com", ["desktop"])
    assert json.loads(route.calls.last.request.content)["visibility"] == "Unlisted"
    await client.aclose()


# ------------------------------------------------------------------- Site-Shot

SITESHOT = "https://api.site-shot.com/"
PNG = b"\x89PNG\r\n\x1a\nnot-really-a-png"


def _siteshot_body(**extra):
    return {
        "image": "data:image/png;base64," + base64.b64encode(PNG).decode(),
        "error": "",
        "response": {"status_code": 200},
        "source_code": "<html><head><title>Hello</title></head><body></body></html>",
        "source_code_status": "ok",
        **extra,
    }


@respx.mock
async def test_siteshot_capture_decodes_the_image_and_html():
    route = respx.get(SITESHOT).mock(return_value=httpx.Response(200, json=_siteshot_body()))
    client = siteshot.SiteshotClient(api_key="secret-key")
    shot = await client.capture("https://example.com", "mobile")
    await client.aclose()

    assert shot.image == PNG
    assert "<title>Hello</title>" in shot.html
    assert "image" not in shot.meta and "source_code" not in shot.meta
    params = route.calls.last.request.url.params
    assert params["url"] == "https://example.com"
    assert params["userkey"] == "secret-key"
    assert (params["response_type"], params["source_code"]) == ("json", "1")
    assert (params["width"], params["height"]) == ("390", "844")


@respx.mock
async def test_siteshot_provider_builds_the_result():
    respx.get(SITESHOT).mock(return_value=httpx.Response(200, json=_siteshot_body()))
    provider = siteshot.SiteshotProvider(siteshot.SiteshotClient(api_key="k"))
    ref = await provider.submit(ScanRequest(url="https://example.com"))
    assert not respx.calls  # nothing is sent until collect (it is billed)
    capture = await provider.collect(ref, ScanRequest(url="https://example.com"), {})
    await provider.client.aclose()

    assert capture.screenshot == PNG
    assert capture.result["title"] == "Hello"
    assert siteshot.summarize(capture.result) == "HTTP 200"
    assert siteshot.parse_highlights(capture.result)["title"] == "Hello"


@respx.mock
async def test_siteshot_failed_capture_is_an_error_without_the_key():
    respx.get(SITESHOT).mock(
        return_value=httpx.Response(200, json={"error": "Page could not be loaded", "image": ""})
    )
    client = siteshot.SiteshotClient(api_key="secret-key")
    with pytest.raises(siteshot.SiteshotError, match="could not be loaded") as excinfo:
        await client.capture("https://example.com")
    await client.aclose()
    assert "secret-key" not in str(excinfo.value)


@respx.mock
async def test_siteshot_status_codes():
    client = siteshot.SiteshotClient(api_key="secret-key")
    respx.get(SITESHOT).mock(return_value=httpx.Response(429))
    with pytest.raises(ScannerRateLimited):
        await client.capture("https://example.com")

    respx.get(SITESHOT).mock(return_value=httpx.Response(403, text="Monthly captures used up"))
    with pytest.raises(siteshot.SiteshotError, match="403"):
        await client.capture("https://example.com")
    await client.aclose()


@respx.mock
async def test_siteshot_key_is_redacted_from_httpx_logs(caplog):
    respx.get(SITESHOT).mock(return_value=httpx.Response(200, json=_siteshot_body()))
    client = siteshot.SiteshotClient(api_key="secret-key")
    with caplog.at_level(logging.INFO, logger="httpx"):
        await client.capture("https://example.com")
    await client.aclose()

    messages = [r.getMessage() for r in caplog.records if r.name == "httpx"]
    assert messages
    assert all("secret-key" not in m for m in messages)
    assert any("userkey=REDACTED" in m for m in messages)


# ------------------------------------------------------------------------- GTI

GTI = "https://www.virustotal.com/api/v3"


def test_gti_url_identifier_is_unpadded_urlsafe_base64():
    assert gti.url_identifier("https://example.com") == "aHR0cHM6Ly9leGFtcGxlLmNvbQ"


@respx.mock
async def test_gti_scan_url_posts_the_url_with_auth_headers():
    route = respx.post(f"{GTI}/urls").mock(
        return_value=httpx.Response(200, json={"data": {"type": "analysis", "id": "u-abc-1"}})
    )
    client = gti.GTIClient(api_key="key", tool_name="domainsentinel")
    assert await client.scan_url("https://example.com") == "u-abc-1"
    await client.aclose()

    request = route.calls.last.request
    assert request.headers["x-apikey"] == "key"
    assert request.headers["x-tool"] == "domainsentinel"
    assert request.content == b"url=https%3A%2F%2Fexample.com"


@respx.mock
async def test_gti_analysis_is_not_ready_until_completed():
    completed = {
        "data": {"attributes": {"status": "completed", "stats": {"malicious": 0}}},
        "meta": {"url_info": {"id": "sha"}},
    }
    respx.get(f"{GTI}/analyses/a1").mock(
        side_effect=[
            httpx.Response(404, json={"error": {"code": "NotFoundError"}}),
            httpx.Response(200, json={"data": {"attributes": {"status": "queued"}}}),
            httpx.Response(200, json={"data": {"attributes": {"status": "in-progress"}}}),
            httpx.Response(200, json=completed),
        ]
    )
    client = gti.GTIClient(api_key="key")
    for _ in range(3):
        with pytest.raises(ScanNotReady):
            await client.get_analysis("a1")
    assert (await client.get_analysis("a1"))["meta"]["url_info"]["id"] == "sha"
    await client.aclose()


@respx.mock
async def test_gti_quota_and_api_errors():
    client = gti.GTIClient(api_key="key")
    respx.post(f"{GTI}/urls").mock(
        return_value=httpx.Response(
            429, json={"error": {"code": "QuotaExceededError", "message": "Quota exceeded"}}
        )
    )
    with pytest.raises(ScannerRateLimited):
        await client.scan_url("https://example.com")

    respx.get(f"{GTI}/urls/x").mock(
        return_value=httpx.Response(
            401, json={"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}}
        )
    )
    with pytest.raises(gti.GTIError, match="WrongCredentialsError: Wrong API key"):
        await client.get_url_report("x")
    await client.aclose()


@respx.mock
async def test_gti_provider_fetches_the_report_for_the_scanned_url():
    url = "https://example.com/"
    report = {"id": "sha", "type": "url", "attributes": {"title": "Example"}}
    route = respx.get(f"{GTI}/urls/{gti.url_identifier(url)}").mock(
        return_value=httpx.Response(200, json={"data": report})
    )
    provider = gti.GTIProvider(gti.GTIClient(api_key="key"))
    # No meta.url_info in the analysis: the id is computed from the URL.
    polled = {"data": {"attributes": {"status": "completed", "stats": {"malicious": 0}}}}
    capture = await provider.collect("u-1", ScanRequest(url=url), polled)
    await provider.client.aclose()

    assert route.called
    assert capture.result["report"] == report
    assert capture.result["analysis"]["stats"] == {"malicious": 0}
    assert capture.screenshot is None and capture.dom is None and capture.har is None


def test_gti_highlights_prefer_the_gti_verdict():
    result = {
        "report": {
            "attributes": {
                "last_final_url": "https://example.com/landing",
                "title": "Example",
                "last_analysis_stats": {
                    "malicious": 1,
                    "suspicious": 1,
                    "harmless": 60,
                    "undetected": 20,
                    "timeout": 0,
                },
                "last_analysis_results": {
                    "A": {"category": "malicious", "result": "phishing"},
                    "B": {"category": "suspicious", "result": "suspicious"},
                    "C": {"category": "harmless", "result": "clean"},
                },
                "threat_names": ["EvilCorp"],
                "outgoing_links": ["https://cdn.other.test/x.js"],
                "gti_assessment": {
                    "verdict": {"value": "VERDICT_BENIGN"},
                    "threat_score": {"value": 3},
                },
            }
        }
    }
    highlights = gti.parse_highlights(result)
    assert highlights["malicious"] is False  # GTI's assessment outranks one engine
    assert highlights["categories"] == ["evilcorp", "phishing"]  # generic labels dropped
    assert highlights["final_url"] == "https://example.com/landing"
    assert highlights["domains"] == ["cdn.other.test"]
    assert gti.summarize(result) == "2/82 engines flagged · GTI: benign (score 3)"


def test_gti_highlights_fall_back_to_engine_counts():
    flagged = {"report": {"attributes": {"last_analysis_stats": {"malicious": 2, "harmless": 50}}}}
    assert gti.parse_highlights(flagged)["malicious"] is True
    assert gti.parse_highlights({"report": {"attributes": {}}})["malicious"] is None
    assert gti.summarize({"report": {"attributes": {}}}) is None
