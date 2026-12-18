"""Site-Shot screenshot API (https://www.site-shot.com/).

  GET https://api.site-shot.com/?url=...&userkey=...&response_type=json&source_code=1

Site-Shot is synchronous: one request renders the page and returns the
screenshot (a base64 data URL in ``image``) and, with ``source_code=1``, the
rendered HTML (``source_code``) in the same JSON response. There is no job to
poll, so the provider captures in ``collect``, under the FETCHING claim, and
``submit`` only mints a local reference: every admitted capture is billed,
failed ones included, so it must run once per attempt rather than once per
polling driver.

In JSON mode a failed capture is HTTP 200 with a non-empty ``error``. HTTP 401
means a missing or unknown key, 403 no plan or captures used up, and 429 more
parallel captures than the plan's workers (not billed, so it is retried).

Site-Shot only accepts the API key as the ``userkey`` query parameter, so the
key is kept out of error messages and redacted from httpx's request log lines.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import uuid as uuidlib
from dataclasses import dataclass, field

import httpx
from bs4 import BeautifulSoup

from . import synthetic
from .provider_base import (
    Capture,
    ScannerError,
    ScannerInfo,
    ScannerRateLimited,
    ScanRequest,
)

# Viewport per screenshot resolution name (the names Cloudflare uses).
_VIEWPORTS = {"desktop": (1280, 800), "tablet": (768, 1024), "mobile": (390, 844)}

_KEY_PARAM = re.compile(r"((?:userkey|user_key)=)[^&\s\"']+", re.IGNORECASE)


def redact(text: str) -> str:
    """Mask a Site-Shot key in a URL or message."""
    return _KEY_PARAM.sub(r"\1REDACTED", text)


class _RedactKeyFilter(logging.Filter):
    """httpx logs every request URL at INFO, query string and all."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact(str(arg)) if _KEY_PARAM.search(str(arg)) else arg for arg in record.args
            )
        return True


_REDACT_FILTER = _RedactKeyFilter()
logging.getLogger("httpx").addFilter(_REDACT_FILTER)  # idempotent for the same instance


class SiteshotError(ScannerError):
    """Site-Shot refused or failed a capture."""


class SiteshotRateLimited(ScannerRateLimited):
    """HTTP 429: more parallel captures than the plan allows."""


@dataclass
class SiteshotCapture:
    image: bytes
    html: str | None
    # The JSON envelope without the bulky image/HTML fields.
    meta: dict = field(default_factory=dict)


def _decode_image(value) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    payload = value.split(",", 1)[1] if value.startswith("data:") else value
    try:
        return base64.b64decode(payload) or None
    except (ValueError, binascii.Error):
        return None


class SiteshotClient:
    def __init__(
        self,
        api_key: str,
        api_base: str = "https://api.site-shot.com/",
        capture_timeout_seconds: int = 60,
    ) -> None:
        self._api_key = api_key
        self._capture_timeout = max(1, min(capture_timeout_seconds, 120))
        # Our timeout must outlast Site-Shot's own capture timeout.
        self._client = httpx.AsyncClient(
            base_url=api_base, timeout=self._capture_timeout + 30.0
        )

    async def capture(self, url: str, resolution: str = "desktop") -> SiteshotCapture:
        width, height = _VIEWPORTS.get(resolution, _VIEWPORTS["desktop"])
        params = {
            "url": url,
            "userkey": self._api_key,
            "response_type": "json",
            "source_code": 1,
            "format": "png",
            "width": width,
            "height": height,
            "timeout": self._capture_timeout * 1000,
        }
        try:
            resp = await self._client.get("/", params=params)
        except httpx.TimeoutException:
            raise SiteshotError(f"capture timed out after {self._capture_timeout + 30}s") from None
        except httpx.HTTPError as exc:  # str(exc) may carry the URL, key included
            raise SiteshotError(f"request failed: {type(exc).__name__}") from None

        if resp.status_code == 429:
            raise SiteshotRateLimited()
        if resp.status_code >= 400:
            raise SiteshotError(f"capture refused ({resp.status_code}): {redact(resp.text[:300])}")
        try:
            data = resp.json()
        except ValueError:
            raise SiteshotError("capture returned a non-JSON response") from None
        if not isinstance(data, dict):
            raise SiteshotError("capture returned an unexpected response")
        if data.get("error"):
            raise SiteshotError(f"capture failed: {redact(str(data['error']))[:300]}")

        image = _decode_image(data.get("image"))
        if image is None:
            raise SiteshotError("capture returned no image")
        html = data.get("source_code") if isinstance(data.get("source_code"), str) else None
        meta = {k: v for k, v in data.items() if k not in ("image", "source_code", "markdown")}
        return SiteshotCapture(image=image, html=html, meta=meta)

    async def aclose(self) -> None:
        await self._client.aclose()


class FakeSiteshotClient:
    """Offline synthetic Site-Shot."""

    async def capture(self, url: str, resolution: str = "desktop") -> SiteshotCapture:
        content = synthetic.derive_content(url, uuidlib.uuid4().hex)
        return SiteshotCapture(
            image=synthetic.make_screenshot_png(content),
            html=synthetic.make_dom_html(content),
            meta={
                "error": "",
                "response": {"status_code": 200},
                "source_code_status": "ok",
                "screenshot_parameters": {"resolution": resolution},
            },
        )

    async def aclose(self) -> None:
        return None


def _page_title(html: str | None) -> str | None:
    if not html:
        return None
    title = BeautifulSoup(html, "html.parser").title
    text = title.get_text(strip=True) if title else ""
    return text or None


class SiteshotProvider:
    """Site-Shot as a scan provider (see ``provider_base``)."""

    info = ScannerInfo(
        name="siteshot",
        label="Site-Shot",
        short_label="Site-Shot",
        description=(
            "Screenshot and rendered HTML from a real browser. No network log (HAR) "
            "or threat verdict."
        ),
        artifacts=("screenshot", "dom"),
        credentials=("SITESHOT_API_KEY",),
    )

    def __init__(self, client: SiteshotClient | FakeSiteshotClient) -> None:
        self.client = client

    async def submit(self, request: ScanRequest) -> str:
        return f"siteshot-{uuidlib.uuid4().hex}"  # the capture itself happens in collect()

    async def poll(self, ref: str) -> dict:
        return {}  # nothing to wait for

    async def collect(self, ref: str, request: ScanRequest, polled: dict) -> Capture:
        shot = await self.client.capture(request.url, request.resolution)
        errors = []
        if shot.html is None:
            errors.append(f"dom: {shot.meta.get('source_code_status') or 'not returned'}")
        return Capture(
            result={
                "scanner": "siteshot",
                "capture_id": ref,
                "url": request.url,
                "title": _page_title(shot.html),
                "capture": shot.meta,
            },
            screenshot=shot.image,
            dom=shot.html,
            errors=errors,
        )


def _status_code(result: dict | None):
    return (((result or {}).get("capture") or {}).get("response") or {}).get("status_code")


def parse_highlights(result: dict | None) -> dict:
    """Normalize a stored Site-Shot result: it has a title and nothing to judge."""
    return {
        "final_url": None,  # Site-Shot does not report where redirects landed
        "title": (result or {}).get("title"),
        "malicious": None,
        "categories": [],
        "technologies": [],
        "domains": [],
        "ips": [],
    }


def summarize(result: dict | None) -> str | None:
    status = _status_code(result)
    return f"HTTP {status}" if status else None
