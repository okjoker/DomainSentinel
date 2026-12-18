"""The interface every scan provider (Cloudflare, Site-Shot, GTI) implements.

A provider turns "scan this URL" into a snapshot in three steps, each mapped
onto the scan lifecycle in ``scanner.py``:

  submit(request) -> ref               QUEUED -> SUBMITTED    claimed, once per scan
  poll(ref) -> polled                  SUBMITTED              unclaimed, repeated
  collect(ref, request, polled)        FETCHING -> COMPLETED  claimed, once per attempt

``poll`` raises ``ScanNotReady`` until the provider has finished. It runs from
every driver at once (scheduler tick + on-demand task), so it must be cheap and
must not spend quota. Anything billed or slow belongs in ``submit`` or
``collect``, which run under an atomic status claim. That is why a synchronous
provider (Site-Shot, which renders the page inside a single HTTP call) does its
work in ``collect`` and ``submit`` only mints a local reference.

Kept free of imports from the provider modules so they can all import it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


class ScanNotReady(Exception):
    """The provider has not finished the scan yet; poll again later."""


class ScannerRateLimited(Exception):
    """The provider asked us to back off (HTTP 429); retry later."""


class ScannerError(RuntimeError):
    """Unexpected error talking to a scan provider."""


class ScannerUnavailable(RuntimeError):
    """The scanner is unknown, or has no credentials configured."""


@dataclass(frozen=True)
class ScanRequest:
    url: str
    # "public" | "private" for providers that support it (Cloudflare); else None.
    visibility: str | None = None
    screenshot_resolutions: tuple[str, ...] = ("desktop",)

    @property
    def resolution(self) -> str:
        return self.screenshot_resolutions[0] if self.screenshot_resolutions else "desktop"


@dataclass
class Capture:
    """What ``collect`` hands back: the result JSON plus whichever artifacts exist."""

    result: dict | None
    screenshot: bytes | None = None
    dom: str | None = None
    har: dict | None = None
    # Optional artifacts that failed without failing the scan ("dom: 400 ...").
    errors: list[str] = field(default_factory=list)
    # An artifact was rate limited: hand the scan back for a retry instead of
    # completing it with a permanent hole in its snapshot.
    rate_limited: bool = False


@dataclass(frozen=True)
class ScannerInfo:
    """Static description of a scanner, served to the UI via ``/api/info``."""

    name: str
    label: str
    short_label: str
    description: str
    artifacts: tuple[str, ...]
    credentials: tuple[str, ...]
    supports_visibility: bool = False
    # Shown next to the picker, e.g. that submissions become public.
    note: str | None = None


class ScanProvider(Protocol):
    info: ScannerInfo

    async def submit(self, request: ScanRequest) -> str: ...

    async def poll(self, ref: str) -> dict: ...

    async def collect(self, ref: str, request: ScanRequest, polled: dict) -> Capture: ...
