"""FastAPI application: REST API + (optionally) the built SPA, in one container."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .api import cron, diffs, domains, scans
from .config import get_settings
from .db import init_db
from .scheduler import shutdown_scheduler, start_scheduler
from .services import providers

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
)
logger = logging.getLogger("domainsentinel")


def _resolve_static_dir(settings) -> Path | None:
    if settings.static_dir:
        path = Path(settings.static_dir)
    else:
        path = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    # Resolved once here so the SPA handler can containment-check against it.
    return path.resolve() if path.exists() else None


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    start_scheduler()
    logger.info(
        "DomainSentinel %s started (fake_cloudflare=%s, scanners: %s)",
        __version__,
        get_settings().use_fake_cloudflare,
        ", ".join(f"{s['name']}={s['mode']}" for s in providers.scanner_catalog()),
    )
    try:
        yield
    finally:
        shutdown_scheduler()
        await providers.aclose_providers()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="DomainSentinel", version=__version__, lifespan=lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(domains.router)
    app.include_router(scans.router)
    app.include_router(diffs.router)
    app.include_router(cron.router)

    @app.get("/healthz", tags=["meta"])
    async def healthz():
        return {
            "status": "ok",
            "version": __version__,
            "fake_cloudflare": settings.use_fake_cloudflare,
        }

    @app.get("/api/info", tags=["meta"])
    async def info():
        return {
            "version": __version__,
            "fake_cloudflare": settings.use_fake_cloudflare,
            "default_scan_interval_hours": settings.default_scan_interval_hours,
            # Scanner picker: each scanner's capabilities and real/fake/unconfigured mode.
            "scanners": providers.scanner_catalog(),
            "default_scanner": providers.DEFAULT_SCANNER,
            "default_visibility": settings.default_visibility,
        }

    static_dir = _resolve_static_dir(settings)
    if static_dir is not None:
        assets = static_dir / "assets"
        if assets.exists():
            app.mount("/assets", StaticFiles(directory=assets), name="assets")

        index_html = static_dir / "index.html"

        def _safe_candidate(full_path: str) -> Path | None:
            """Resolve a request path inside the SPA dir, or None if it escapes.

            Starlette does not normalize percent-encoded segments in a ``:path``
            param, so ``/..%2F..%2F.env`` arrives here as a literal ``../../.env``.
            Resolving and then checking containment is what makes that safe --
            never join the raw path and serve whatever lands.
            """
            if not full_path:
                return None
            try:
                candidate = (static_dir / full_path).resolve()
            except (OSError, ValueError):  # NUL bytes, over-long names, bad UNC
                return None
            if candidate != static_dir and static_dir not in candidate.parents:
                return None
            return candidate if candidate.is_file() else None

        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa(full_path: str):
            # API + health routes are matched earlier; never let them fall through to index.html.
            if full_path.startswith(("api/", "healthz")):
                raise HTTPException(status_code=404, detail="not found")
            candidate = _safe_candidate(full_path)
            if candidate is not None:
                return FileResponse(candidate)
            return FileResponse(index_html)

        logger.info("serving SPA from %s", static_dir)
    else:

        @app.get("/", include_in_schema=False)
        async def root():
            return {
                "app": "DomainSentinel",
                "docs": "/docs",
                "note": "SPA build not found; run the frontend dev server or build it.",
            }

    return app


app = create_app()
