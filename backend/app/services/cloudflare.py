"""Cloudflare URL Scanner v2 client.

Workflow (https://developers.cloudflare.com/radar/investigate/url-scanner/):
  1. POST   /accounts/{account_id}/urlscanner/v2/scan        -> returns scan uuid
  2. GET    /accounts/{account_id}/urlscanner/v2/result/{id} -> 404 until ready, then 200
  3. GET    /accounts/{account_id}/urlscanner/v2/screenshots/{id}.png?resolution=desktop
  4. GET    /accounts/{account_id}/urlscanner/v2/har/{id}
  5. GET    /accounts/{account_id}/urlscanner/v2/dom/{id}

``FakeCloudflareClient`` implements the same surface using synthetic artifacts so
the app runs with no credentials (local dev, demos, tests). ``CloudflareProvider``
adapts either client to the provider interface in ``provider_base``.

Visibility is per scan: "Public" scans are listed in Cloudflare Radar's recent
scans and search; "Unlisted" scans are reachable only by their uuid. Cloudflare
also unlists a scan on its own if it fails or looks like it contains PII.
"""

from __future__ import annotations

import uuid as uuidlib
from typing import Protocol

import httpx

from . import synthetic
from .provider_base import (  # ScanNotReady is re-exported for existing importers
    Capture,
    ScannerError,
    ScannerInfo,
    ScannerRateLimited,
    ScanNotReady,
    ScanRequest,
)


class CloudflareError(ScannerError):
    """Unexpected error talking to the Cloudflare API."""


class CloudflareRateLimited(ScannerRateLimited):
    """Raised on HTTP 429 from Cloudflare so the caller can retry later."""


# Domain visibility -> Cloudflare's visibility value.
_VISIBILITY = {"public": "Public", "private": "Unlisted"}


class CloudflareScanner(Protocol):
    async def create_scan(
        self, url: str, screenshot_resolutions: list[str], visibility: str | None = None
    ) -> str: ...
    async def get_result(self, scan_id: str) -> dict: ...
    async def get_screenshot(self, scan_id: str, resolution: str = "desktop") -> bytes | None: ...
    async def get_har(self, scan_id: str) -> dict | None: ...
    async def get_dom(self, scan_id: str) -> str | None: ...
    async def aclose(self) -> None: ...


def _extract_uuid(data: dict) -> str:
    if isinstance(data, dict):
        if isinstance(data.get("uuid"), str):
            return data["uuid"]
        result = data.get("result")
        if isinstance(result, dict):
            if isinstance(result.get("uuid"), str):
                return result["uuid"]
            # Cloudflare's 409 "recently scanned" body returns the existing scan
            # under result.tasks[].uuid — adopt it instead of failing.
            tasks = result.get("tasks")
            if isinstance(tasks, list):
                for task in tasks:
                    if isinstance(task, dict) and isinstance(task.get("uuid"), str):
                        return task["uuid"]
    raise CloudflareError(f"could not find scan uuid in create response: {data!r}")


class CloudflareClient:
    def __init__(
        self,
        api_token: str,
        account_id: str,
        api_base: str,
        visibility: str = "Unlisted",
        timeout: float = 30.0,
    ) -> None:
        self._visibility = visibility
        base_url = f"{api_base.rstrip('/')}/accounts/{account_id}/urlscanner/v2"
        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers={"Authorization": f"Bearer {api_token}"},
            timeout=timeout,
        )

    async def create_scan(
        self, url: str, screenshot_resolutions: list[str], visibility: str | None = None
    ) -> str:
        """Submit a scan. ``visibility`` is "Public" or "Unlisted" (client default if None)."""
        payload: dict = {"url": url, "visibility": visibility or self._visibility}
        if screenshot_resolutions:
            payload["screenshotsResolutions"] = screenshot_resolutions
        resp = await self._client.post("/scan", json=payload)
        if resp.status_code == 429:
            raise CloudflareRateLimited()
        if resp.status_code == 409:
            # "Submission unsuccessful: website was recently scanned." Cloudflare
            # dedups recent submissions and returns the existing scan's uuid in the
            # body; adopt it so we surface the most recent result instead of failing.
            try:
                return _extract_uuid(resp.json())
            except Exception:  # noqa: BLE001 — fall through to a clear error
                raise CloudflareError(
                    f"create_scan dedup (409) without a reusable uuid: {resp.text[:300]}"
                )
        if resp.status_code >= 400:
            raise CloudflareError(f"create_scan failed ({resp.status_code}): {resp.text[:300]}")
        return _extract_uuid(resp.json())

    async def get_result(self, scan_id: str) -> dict:
        resp = await self._client.get(f"/result/{scan_id}")
        if resp.status_code == 404:
            raise ScanNotReady()
        if resp.status_code == 429:
            raise CloudflareRateLimited()
        if resp.status_code >= 400:
            raise CloudflareError(f"get_result failed ({resp.status_code}): {resp.text[:300]}")
        data = resp.json()
        # Some endpoints wrap the payload as {"success":..., "result": {...}}.
        if isinstance(data, dict) and "result" in data and isinstance(data["result"], dict):
            return data["result"]
        return data

    async def get_screenshot(self, scan_id: str, resolution: str = "desktop") -> bytes | None:
        resp = await self._client.get(
            f"/screenshots/{scan_id}.png", params={"resolution": resolution}
        )
        if resp.status_code == 404:
            return None
        if resp.status_code == 429:
            raise CloudflareRateLimited()
        if resp.status_code >= 400:
            raise CloudflareError(f"get_screenshot failed ({resp.status_code})")
        return resp.content

    async def get_har(self, scan_id: str) -> dict | None:
        resp = await self._client.get(f"/har/{scan_id}")
        if resp.status_code == 404:
            return None
        if resp.status_code == 429:
            raise CloudflareRateLimited()
        if resp.status_code >= 400:
            raise CloudflareError(f"get_har failed ({resp.status_code})")
        return resp.json()

    async def get_dom(self, scan_id: str) -> str | None:
        resp = await self._client.get(f"/dom/{scan_id}")
        if resp.status_code == 404:
            return None
        if resp.status_code == 429:
            raise CloudflareRateLimited()
        if resp.status_code >= 400:
            raise CloudflareError(f"get_dom failed ({resp.status_code})")
        return resp.text

    async def aclose(self) -> None:
        await self._client.aclose()


class FakeCloudflareClient:
    """Offline synthetic scanner. Results are immediately ready (no polling delay)."""

    _MAX_TRACKED_SCANS = 1000

    def __init__(self) -> None:
        self._urls: dict[str, str] = {}

    async def create_scan(
        self, url: str, screenshot_resolutions: list[str], visibility: str | None = None
    ) -> str:
        scan_id = uuidlib.uuid4().hex
        # The client is a cached singleton, so drop the oldest entries instead of
        # growing without bound on a long-running demo instance.
        while len(self._urls) >= self._MAX_TRACKED_SCANS:
            self._urls.pop(next(iter(self._urls)))
        self._urls[scan_id] = url
        return scan_id

    def _content(self, scan_id: str) -> dict:
        return synthetic.derive_content(self._urls.get(scan_id, ""), scan_id)

    async def get_result(self, scan_id: str) -> dict:
        return synthetic.make_result(self._content(scan_id), scan_id)

    async def get_screenshot(self, scan_id: str, resolution: str = "desktop") -> bytes | None:
        return synthetic.make_screenshot_png(self._content(scan_id))

    async def get_har(self, scan_id: str) -> dict | None:
        return synthetic.make_har(self._content(scan_id))

    async def get_dom(self, scan_id: str) -> str | None:
        return synthetic.make_dom_html(self._content(scan_id))

    async def aclose(self) -> None:  # nothing to close
        return None


class CloudflareProvider:
    """Cloudflare URL Scanner v2 as a scan provider (see ``provider_base``)."""

    info = ScannerInfo(
        name="cloudflare",
        label="Cloudflare URL Scanner",
        short_label="Cloudflare",
        description=(
            "Screenshot, rendered DOM, full network log (HAR), threat verdict and "
            "detected technologies."
        ),
        artifacts=("screenshot", "dom", "har", "verdict"),
        credentials=("CF_API_TOKEN", "CF_ACCOUNT_ID"),
        supports_visibility=True,
        note="Public scans are listed in Cloudflare Radar's recent scans and search.",
    )

    def __init__(self, client: CloudflareScanner) -> None:
        self.client = client

    async def submit(self, request: ScanRequest) -> str:
        return await self.client.create_scan(
            request.url,
            list(request.screenshot_resolutions),
            visibility=_VISIBILITY.get(request.visibility or ""),
        )

    async def poll(self, ref: str) -> dict:
        return await self.client.get_result(ref)  # raises ScanNotReady until ready

    async def collect(self, ref: str, request: ScanRequest, polled: dict) -> Capture:
        # Artifacts are best-effort. Cloudflare can legitimately error on one of
        # them -- e.g. DOM 400 when none was captured for a page -- and a single
        # missing artifact must not fail an otherwise-good scan. Each is fetched
        # independently; the result JSON (``polled``) is already in hand.
        capture = Capture(result=polled)
        fetchers = (
            ("screenshot", lambda: self.client.get_screenshot(ref, request.resolution)),
            ("dom", lambda: self.client.get_dom(ref)),
            ("har", lambda: self.client.get_har(ref)),
        )
        for name, fetch in fetchers:
            try:
                setattr(capture, name, await fetch())
            except ScannerRateLimited:
                capture.rate_limited = True
            except Exception as exc:  # noqa: BLE001 — optional artifact
                capture.errors.append(f"{name}: {exc}")
        return capture


def summarize(result: dict | None) -> str | None:
    """One-line verdict for the scan list. Cloudflare's own fields already cover it."""
    return None
