"""Scanner registry: which scan providers exist, whether each can run, and lookup.

Every domain picks a scanner (``Domain.scanner``) and every scan records the one
it ran with (``Scan.scanner``). Each scanner is in one of three modes:

  real          credentials configured: calls the provider's API
  fake          synthetic results (demo mode, tests)
  unconfigured  no credentials while scanning runs for real: refused

``CF_FAKE=true`` forces every scanner to fake, so an offline demo never spends a
Site-Shot or GTI key that happens to be in ``.env``. Otherwise a scanner with
credentials is real. A scanner without credentials is fake only in zero-config
demo mode (no Cloudflare credentials either). Once Cloudflare runs for real it
is unconfigured instead, so synthetic verdicts never mix with real monitoring.
"""

from __future__ import annotations

import logging

from ..config import Settings, get_settings
from . import cloudflare, gti, siteshot
from .differ import parse_highlights as cloudflare_highlights
from .provider_base import ScannerInfo, ScannerUnavailable, ScanProvider

logger = logging.getLogger("domainsentinel.providers")

DEFAULT_SCANNER = "cloudflare"
REAL, FAKE, UNCONFIGURED = "real", "fake", "unconfigured"

SCANNERS: dict[str, ScannerInfo] = {
    info.name: info
    for info in (
        cloudflare.CloudflareProvider.info,
        siteshot.SiteshotProvider.info,
        gti.GTIProvider.info,
    )
}

# Result JSON -> the differ's normalized highlight fields, per scanner.
_HIGHLIGHTS = {
    "cloudflare": cloudflare_highlights,
    "siteshot": siteshot.parse_highlights,
    "gti": gti.parse_highlights,
}
# Result JSON -> one-line verdict for the scan list (or None).
_SUMMARIES = {
    "cloudflare": cloudflare.summarize,
    "siteshot": siteshot.summarize,
    "gti": gti.summarize,
}


def _has_credentials(name: str, settings: Settings) -> bool:
    if name == "cloudflare":
        return bool(settings.cf_api_token and settings.cf_account_id)
    if name == "siteshot":
        return bool(settings.siteshot_api_key)
    if name == "gti":
        return bool(settings.gti_api_key)
    return False


def scanner_mode(name: str, settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    if settings.cf_fake:
        return FAKE
    if _has_credentials(name, settings):
        return REAL
    if not _has_credentials(DEFAULT_SCANNER, settings):
        return FAKE  # zero-config demo mode
    return UNCONFIGURED


def ensure_available(name: str) -> ScannerInfo:
    """The scanner's info, or ScannerUnavailable if it is unknown or unconfigured."""
    info = SCANNERS.get(name)
    if info is None:
        raise ScannerUnavailable(f"unknown scanner {name!r}")
    if scanner_mode(name) == UNCONFIGURED:
        raise ScannerUnavailable(
            f"{info.label} is not configured: set {' and '.join(info.credentials)}"
        )
    return info


def scanner_catalog() -> list[dict]:
    """Every scanner with its current mode, for the UI's scanner picker."""
    settings = get_settings()
    return [
        {
            "name": info.name,
            "label": info.label,
            "short_label": info.short_label,
            "description": info.description,
            "artifacts": list(info.artifacts),
            "credentials": list(info.credentials),
            "supports_visibility": info.supports_visibility,
            "note": info.note,
            "mode": scanner_mode(info.name, settings),
        }
        for info in SCANNERS.values()
    ]


_instances: dict[tuple[str, str], ScanProvider] = {}


def get_provider(name: str) -> ScanProvider:
    """The provider to run a scan with; raises ScannerUnavailable if it cannot run."""
    ensure_available(name)
    mode = scanner_mode(name)
    key = (name, mode)
    if key not in _instances:
        _instances[key] = _build(name, mode == FAKE, get_settings())
    return _instances[key]


def _build(name: str, fake: bool, settings: Settings) -> ScanProvider:
    if name == "cloudflare":
        return cloudflare.CloudflareProvider(
            cloudflare.FakeCloudflareClient()
            if fake
            else cloudflare.CloudflareClient(
                api_token=settings.cf_api_token,
                account_id=settings.cf_account_id,
                api_base=settings.cf_api_base,
                visibility=settings.cf_visibility,
            )
        )
    if name == "siteshot":
        return siteshot.SiteshotProvider(
            siteshot.FakeSiteshotClient()
            if fake
            else siteshot.SiteshotClient(
                api_key=settings.siteshot_api_key,
                api_base=settings.siteshot_api_base,
                capture_timeout_seconds=settings.siteshot_timeout_seconds,
            )
        )
    if name == "gti":
        return gti.GTIProvider(
            gti.FakeGTIClient()
            if fake
            else gti.GTIClient(
                api_key=settings.gti_api_key,
                api_base=settings.gti_api_base,
                tool_name=settings.gti_tool_name,
            )
        )
    raise ScannerUnavailable(f"unknown scanner {name!r}")


async def aclose_providers() -> None:
    """Close provider HTTP clients (app shutdown); later lookups build new ones."""
    instances = list(_instances.values())
    _instances.clear()
    for provider in instances:
        try:
            await provider.client.aclose()  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 — best-effort shutdown
            logger.debug("error closing %s client", provider.info.name, exc_info=True)


def effective_visibility(domain) -> str:
    """A domain's visibility, or the CF_VISIBILITY default if it never chose one."""
    if domain.visibility in ("public", "private"):
        return domain.visibility
    return get_settings().default_visibility


def highlights(name: str | None, result: dict | None) -> dict:
    """Normalize a scan's stored result JSON, whichever scanner produced it."""
    return _HIGHLIGHTS.get(name or DEFAULT_SCANNER, cloudflare_highlights)(result)


def summarize(name: str | None, result: dict | None) -> str | None:
    """One-line verdict for the scan list; never raises (display only)."""
    if result is None:
        return None
    summarize_fn = _SUMMARIES.get(name or DEFAULT_SCANNER)
    try:
        return summarize_fn(result) if summarize_fn else None
    except Exception:  # noqa: BLE001
        logger.debug("could not summarize %s result", name, exc_info=True)
        return None
