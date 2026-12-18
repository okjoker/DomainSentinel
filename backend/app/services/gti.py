"""Google Threat Intelligence (VirusTotal API v3) URL scanning.

Workflow (https://gtidocs.virustotal.com/reference/scan-url):
  1. POST /urls            form ``url=...``  -> {"data": {"type": "analysis", "id": ...}}
  2. GET  /analyses/{id}                     -> data.attributes.status:
                                                queued | in-progress | completed
  3. GET  /urls/{url_id}                     -> the URL object: per-engine results,
                                                GTI assessment, title, final URL, ...

``url_id`` is the URL in unpadded URL-safe base64 (the API canonicalizes it), or
the SHA-256 the analysis reports under ``meta.url_info.id``. Auth is the
``x-apikey`` header; GTI returns ``gti_assessment`` only when ``x-tool`` is set.

GTI renders the page itself but exposes no screenshot, DOM or HAR through this
API: a GTI scan is a verdict, not a snapshot. Submissions are added to the GTI
dataset and visible to its community -- GTI's docs warn against submitting
sensitive URLs. (Private Scanning, ``POST /private/urls``, keeps them private but
needs a GTI Enterprise licence and is not used here.)
"""

from __future__ import annotations

import base64
import hashlib
import uuid as uuidlib
from urllib.parse import urlparse

import httpx

from . import synthetic
from .provider_base import (
    Capture,
    ScannerError,
    ScannerInfo,
    ScannerRateLimited,
    ScanNotReady,
    ScanRequest,
)


class GTIError(ScannerError):
    """Unexpected error talking to the GTI API."""


class GTIRateLimited(ScannerRateLimited):
    """HTTP 429 (QuotaExceededError / TooManyRequestsError)."""


def url_identifier(url: str) -> str:
    """The base64 form of a VirusTotal URL identifier."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _error_detail(resp: httpx.Response) -> str:
    """``code: message`` from a v3 error body ({"error": {"code", "message"}})."""
    try:
        error = (resp.json() or {}).get("error") or {}
    except ValueError:
        return resp.text[:300]
    if not isinstance(error, dict):
        return resp.text[:300]
    return ": ".join(str(p) for p in (error.get("code"), error.get("message")) if p) or resp.text[:300]


class GTIClient:
    def __init__(
        self,
        api_key: str,
        api_base: str = "https://www.virustotal.com/api/v3",
        tool_name: str = "domainsentinel",
        timeout: float = 30.0,
    ) -> None:
        self._client = httpx.AsyncClient(
            base_url=api_base.rstrip("/"),
            headers={"x-apikey": api_key, "x-tool": tool_name, "accept": "application/json"},
            timeout=timeout,
        )

    @staticmethod
    def _check(resp: httpx.Response, operation: str) -> None:
        if resp.status_code == 429:
            raise GTIRateLimited()
        if resp.status_code >= 400:
            raise GTIError(f"{operation} failed ({resp.status_code}): {_error_detail(resp)}")

    async def scan_url(self, url: str) -> str:
        """Submit a URL for analysis; returns the analysis id."""
        resp = await self._client.post("/urls", data={"url": url})
        self._check(resp, "scan_url")
        analysis_id = ((resp.json() or {}).get("data") or {}).get("id")
        if not isinstance(analysis_id, str):
            raise GTIError(f"no analysis id in scan response: {resp.text[:300]}")
        return analysis_id

    async def get_analysis(self, analysis_id: str) -> dict:
        """The analysis object once completed; raises ScanNotReady before that."""
        resp = await self._client.get(f"/analyses/{analysis_id}")
        if resp.status_code == 404:  # not visible yet right after submission
            raise ScanNotReady()
        self._check(resp, "get_analysis")
        body = resp.json() or {}
        status = ((body.get("data") or {}).get("attributes") or {}).get("status")
        if status != "completed":
            raise ScanNotReady()
        return body

    async def get_url_report(self, url_id: str) -> dict:
        """The URL object (``data``) for a URL identifier."""
        resp = await self._client.get(f"/urls/{url_id}")
        if resp.status_code == 404:  # analysis finished but the report is not indexed yet
            raise ScanNotReady()
        self._check(resp, "get_url_report")
        return (resp.json() or {}).get("data") or {}

    async def aclose(self) -> None:
        await self._client.aclose()


class FakeGTIClient:
    """Offline synthetic GTI. Analyses complete immediately."""

    _MAX_TRACKED = 1000

    def __init__(self) -> None:
        self._analyses: dict[str, str] = {}  # analysis id -> url
        self._latest: dict[str, str] = {}  # url id (sha256 or base64) -> analysis id

    def _remember(self, mapping: dict, key: str, value: str) -> None:
        while len(mapping) >= self._MAX_TRACKED:  # cached singleton: stay bounded
            mapping.pop(next(iter(mapping)))
        mapping[key] = value

    async def scan_url(self, url: str) -> str:
        sha = hashlib.sha256(url.encode()).hexdigest()
        analysis_id = f"u-{sha}-{uuidlib.uuid4().hex[:10]}"
        self._remember(self._analyses, analysis_id, url)
        for url_id in (sha, url_identifier(url)):
            self._remember(self._latest, url_id, analysis_id)
        return analysis_id

    async def get_analysis(self, analysis_id: str) -> dict:
        url = self._analyses.get(analysis_id)
        if url is None:
            raise ScanNotReady()
        report = self._report(analysis_id, url)
        return {
            "data": {
                "id": analysis_id,
                "type": "analysis",
                "attributes": {
                    "status": "completed",
                    "stats": report["attributes"]["last_analysis_stats"],
                    "date": report["attributes"]["last_analysis_date"],
                },
            },
            "meta": {"url_info": {"id": report["id"], "url": url}},
        }

    async def get_url_report(self, url_id: str) -> dict:
        analysis_id = self._latest.get(url_id)
        if analysis_id is None:
            raise ScanNotReady()
        return self._report(analysis_id, self._analyses[analysis_id])

    @staticmethod
    def _report(analysis_id: str, url: str) -> dict:
        return synthetic.make_gti_report(synthetic.derive_content(url, analysis_id))

    async def aclose(self) -> None:
        return None


class GTIProvider:
    """GTI URL analysis as a scan provider (see ``provider_base``)."""

    info = ScannerInfo(
        name="gti",
        label="Google Threat Intelligence",
        short_label="GTI",
        description=(
            "Multi-engine and GTI threat verdicts, threat categories, final URL and page "
            "title. No screenshot, DOM or network log."
        ),
        artifacts=("verdict",),
        credentials=("GTI_API_KEY",),
        note=(
            "URLs submitted to GTI are added to its dataset and visible to the "
            "GTI / VirusTotal community."
        ),
    )

    def __init__(self, client: GTIClient | FakeGTIClient) -> None:
        self.client = client

    async def submit(self, request: ScanRequest) -> str:
        return await self.client.scan_url(request.url)

    async def poll(self, ref: str) -> dict:
        return await self.client.get_analysis(ref)

    async def collect(self, ref: str, request: ScanRequest, polled: dict) -> Capture:
        url_id = ((polled.get("meta") or {}).get("url_info") or {}).get("id")
        report = await self.client.get_url_report(url_id or url_identifier(request.url))
        analysis = (polled.get("data") or {}).get("attributes") or {}
        return Capture(
            result={
                "scanner": "gti",
                "analysis_id": ref,
                "analysis": {key: analysis.get(key) for key in ("status", "date", "stats")},
                "report": report,
            }
        )


# Engine results that only say "flagged", not what the threat is.
_GENERIC_RESULTS = {"malicious", "suspicious"}


def _attributes(result: dict | None) -> dict:
    return (((result or {}).get("report") or {}).get("attributes")) or {}


def _stats(result: dict | None) -> dict:
    stats = _attributes(result).get("last_analysis_stats")
    if not stats:
        stats = ((result or {}).get("analysis") or {}).get("stats")
    return stats if isinstance(stats, dict) else {}


def _gti_value(attrs: dict, key: str):
    entry = (attrs.get("gti_assessment") or {}).get(key) or {}
    return entry.get("value") if isinstance(entry, dict) else None


def parse_highlights(result: dict | None) -> dict:
    """Normalize a stored GTI result into the differ's highlight fields."""
    attrs = _attributes(result)
    stats = _stats(result)

    verdict = _gti_value(attrs, "verdict")
    if verdict and verdict != "VERDICT_UNKNOWN":
        malicious = verdict == "VERDICT_MALICIOUS"
    elif stats:
        malicious = (stats.get("malicious") or 0) > 0
    else:
        malicious = None

    # Threat categories: what flagging engines called it, plus named threats.
    categories = set()
    for engine in (attrs.get("last_analysis_results") or {}).values():
        if isinstance(engine, dict) and engine.get("category") in ("malicious", "suspicious"):
            label = str(engine.get("result") or engine["category"]).strip().lower()
            categories.add(label)
    categories.update(str(t).strip().lower() for t in attrs.get("threat_names") or [] if t)
    # "phishing" says more than "malicious". Keeping both would raise a new-category
    # alert whenever one more engine echoes the generic label.
    specific = categories - _GENERIC_RESULTS
    if specific:
        categories = specific

    technologies = sorted(
        {
            t.get("name")
            for t in attrs.get("web_technologies") or []
            if isinstance(t, dict) and t.get("name")
        }
    )
    links = [*(attrs.get("outgoing_links") or []), *(attrs.get("redirection_chain") or [])]
    domains = sorted({urlparse(link).hostname for link in links if isinstance(link, str)} - {None})

    return {
        "final_url": attrs.get("last_final_url") or attrs.get("url"),
        "title": attrs.get("title"),
        "malicious": malicious,
        "categories": sorted(categories),
        "technologies": technologies,
        "domains": domains,
        "ips": [],
    }


def summarize(result: dict | None) -> str | None:
    """e.g. "4/90 engines flagged · GTI: malicious (score 85)"."""
    stats = _stats(result)
    parts = []
    if stats:
        total = sum(v for v in stats.values() if isinstance(v, int))
        flagged = (stats.get("malicious") or 0) + (stats.get("suspicious") or 0)
        parts.append(f"{flagged}/{total} engines flagged")
    attrs = _attributes(result)
    verdict = _gti_value(attrs, "verdict")
    if verdict:
        text = f"GTI: {verdict.removeprefix('VERDICT_').lower()}"
        score = _gti_value(attrs, "threat_score")
        if isinstance(score, int):
            text += f" (score {score})"
        parts.append(text)
    return " · ".join(parts) or None
