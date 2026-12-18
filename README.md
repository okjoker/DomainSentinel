# 🛡️ DomainSentinel

Domain **change monitoring** with a per-domain choice of scanner: the
[Cloudflare URL Scanner](https://developers.cloudflare.com/radar/investigate/url-scanner/)
(default), [Site-Shot](https://www.site-shot.com/), or
[Google Threat Intelligence](https://gtidocs.virustotal.com/).
Ingest domains via an API, scan them on a schedule (screenshot + DOM + HAR +
verdict + DNS), and get the **differences between scans highlighted** — visual
changes, new third-party hosts, DOM edits, threat-verdict flips, and DNS record
changes (NS/MX/TXT/SPF/DMARC).

Built to run as a single container on **GCP Cloud Run**. Runs locally with **zero
configuration** in a demo mode that uses a synthetic scanner, so you can try the
whole thing — including diffs — without any Cloudflare credentials.

---

## What it does

- **Ingest** domains to monitor via `POST /api/domains`.
- **Scan** each URL with the domain's chosen [scanner](#scanners). The default,
  the Cloudflare URL Scanner v2 API, captures the **screenshot**, rendered
  **DOM**, and **HAR** (full network log), plus the scan **verdict** and detected
  technologies; each Cloudflare domain can be scanned **publicly or privately**.
- **Snapshot DNS** with every scan: **NS**, **MX**, and **TXT** records plus the
  parsed **SPF** and **DMARC** policies for the domain's zone.
- **Re-scan** on demand and on a schedule set by each domain's **severity**
  tag: `high` daily, `medium` weekly, `low` monthly.
- **Diff** every new scan against the previous one and surface what changed,
  scored by severity (`none → low → medium → high`).
- **Visualize** it all in a polished React dashboard with a side-by-side diff view.

## How it works

```
React/TS SPA  ──/api──>  FastAPI  ──>  Scanner lifecycle  ──>  Cloudflare URL Scanner v2
   (dashboard,                │              │
    diff view)                │              ├─ Differ (screenshot / DOM / HAR / verdict / DNS)
                              │              │
                       Storage layer         └─ Scheduler (in-process) + POST /api/cron/tick
                       ├─ MetadataStore: SQLAlchemy (SQLite → Postgres)
                       └─ BlobStore:     local filesystem → Google Cloud Storage
```

Cloudflare scanning is **asynchronous**, so each scan moves through a state
machine that is safe on stateless Cloud Run instances:

```
QUEUED ─submit─> SUBMITTED ─result ready─> FETCHING ─artifacts stored─> COMPLETED
                    │ 404 = still scanning (poll)                         │
                    └────────────── timeout ──────────────> FAILED        └─> auto-diff vs previous
```

A single **tick** (`POST /api/cron/tick`, also run by an in-process scheduler)
submits due rescans and advances in-flight scans. On-demand scans additionally
kick a background poll for snappy feedback while the instance is warm.

### Scan schedule

Each domain carries a **severity** tag that sets how often it is rescanned:

| Severity | Rescanned | Interval |
|---|---|---|
| `high` | daily | 24 h |
| `medium` (default) | weekly | 168 h |
| `low` | monthly | 720 h (30 days) |

Changing a domain's severity reschedules it from its last scan, so raising it
takes effect right away. The cadence follows the tag: `interval_hours` is
reported by the API but cannot be set directly. Domains created before severity
tags were added are tagged from their old interval (up to 24 h → `high`, up to a
week → `medium`, longer → `low`), so existing daily domains stay daily.

A domain's severity is how much you care about it; it is separate from the
severity a **diff** is scored with (below), which rates a detected change.

### Scanners

Each domain picks the scanner it is scanned with (`scanner`, default
`cloudflare`). They capture different things:

| Scanner | `scanner` | Captures | Credentials |
|---|---|---|---|
| Cloudflare URL Scanner (default) | `cloudflare` | screenshot, DOM, HAR, verdict, technologies | `CF_API_TOKEN` + `CF_ACCOUNT_ID` |
| Site-Shot | `siteshot` | screenshot, rendered DOM (no HAR, no verdict) | `SITESHOT_API_KEY` |
| Google Threat Intelligence | `gti` | multi-engine + GTI verdict, threat categories, final URL, title (no screenshot, DOM or HAR) | `GTI_API_KEY` |

- **Visibility (Cloudflare).** Each Cloudflare domain is `public` or `private`.
  Public scans are listed in Cloudflare Radar's recent scans and search; private
  scans are *Unlisted* (reachable only by their scan ID). New domains default to
  `CF_VISIBILITY` (Unlisted → private), and each scan records the visibility it
  was submitted with.
- **GTI submissions are public.** URLs sent to GTI are added to its dataset and
  visible to the GTI / VirusTotal community, so don't use it for URLs that must
  stay private. GTI's private scanning (Enterprise licence) is not used.
- **Switching scanner** (or visibility) applies to every scan not yet submitted,
  including one already queued; a scan in flight finishes as it started. Each
  scanner renders and judges a page its own way, so the first scan after a
  switch is compared with the previous one on **DNS only**, and from the next
  scan on, the new scanner's scans are compared in full.
- **Demo mode.** `CF_FAKE=true` makes every scanner synthetic. Otherwise a
  scanner with credentials scans for real. A scanner without credentials is
  synthetic only when Cloudflare has none either (zero-config demo); once
  Cloudflare is configured, an unkeyed scanner shows as *not configured* and
  the API refuses it, so synthetic verdicts never mix with real ones.

Site-Shot captures synchronously (one billed request per scan, made once the
scan is claimed), and its API key travels as a query parameter, so it is
redacted from error messages and from httpx's request logs.

## Tech stack

| Layer      | Choice                                                              |
|------------|--------------------------------------------------------------------|
| Backend    | Python 3.11 · FastAPI · SQLAlchemy 2 (async) · httpx · APScheduler  |
| Diffing    | Pillow (visual) · BeautifulSoup + difflib (DOM) · custom HAR/verdict|
| Frontend   | React 18 · TypeScript · Vite · Tailwind · TanStack Query · Router   |
| Storage    | SQLite + filesystem (default) → Cloud SQL Postgres + GCS (config swap) |
| Packaging  | Multi-stage Docker image · Cloud Run · Cloud Scheduler              |

---

## Quick start (demo mode, no credentials)

### With Docker

```bash
docker compose up --build
# open http://localhost:8080
```

### With Make (local toolchain)

```bash
make setup            # venv + npm install
make build-frontend   # build the SPA (served by the API)
make dev-backend      # http://localhost:8080  (demo mode)
```

Add a domain (e.g. `example.com`) in the UI and click **Scan now** twice — the
synthetic scanner produces realistic, partly-changing artifacts so the diff view
lights up immediately.

## Local development (hot reload)

Run the API and the Vite dev server in two terminals:

```bash
make dev-backend     # FastAPI on :8080 (CF_FAKE=true)
make dev-frontend    # Vite on :5173, proxies /api -> :8080
# develop against http://localhost:5173
```

## Scanning real domains

1. Create a Cloudflare API token with the **Account → URL Scanner: Edit**
   permission, and note your **Account ID**.
2. `cp .env.example .env` and set:
   ```
   CF_API_TOKEN=...
   CF_ACCOUNT_ID=...
   CF_FAKE=false
   ```
3. Restart. (If `CF_API_TOKEN`/`CF_ACCOUNT_ID` are unset, the app automatically
   falls back to the synthetic scanner.)

To offer the other [scanners](#scanners), add their keys too:

```
SITESHOT_API_KEY=...   # Site-Shot account key (site-shot.com)
GTI_API_KEY=...        # Google Threat Intelligence / VirusTotal API key
```

The scanner picker in the UI marks scanners without a key as *not configured*.

---

## API reference

| Method & path | Description |
|---|---|
| `POST /api/domains` | Ingest a domain `{url, label?, severity?, scanner?, visibility?, scan_now?}` (`severity` defaults to `medium`, `scanner` to `cloudflare`, `visibility` to `CF_VISIBILITY`); 400 if the scanner has no credentials |
| `GET /api/domains` | List monitored domains (with severity, scanner, visibility, last status + last change severity) |
| `GET /api/domains/{id}` | Domain detail + scan history + latest diff |
| `PATCH /api/domains/{id}` | Update label / severity / active / scanner / visibility |
| `DELETE /api/domains/{id}` | Stop monitoring and delete |
| `POST /api/domains/{id}/scan` | Trigger an on-demand scan (202) |
| `GET /api/scans/{id}` | Scan status + parsed highlights |
| `GET /api/scans/{id}/screenshot` · `/dom` · `/har` | Download an artifact |
| `GET /api/domains/{id}/diff/latest` | Most recent diff for a domain |
| `GET /api/domains/{id}/diffs` | All diffs for a domain |
| `POST /api/domains/{id}/diff?from_scan=&to_scan=` | Diff an explicit scan pair (idempotent) |
| `GET /api/diffs/{id}` · `/screenshot` | Diff detail / overlay image |
| `POST /api/cron/tick` | Advance the scan lifecycle (Cloud Scheduler) |
| `GET /api/info` | Version, demo mode, and each scanner with its mode (`real` / `fake` / `unconfigured`) |
| `GET /healthz` | Health check |

Interactive docs at `/docs` (Swagger UI).

## How diffing works

Each completed scan is compared with the previous completed scan across five
dimensions; the overall **severity** is the strongest signal found:

- **Screenshot** — pixel difference, similarity %, and a red-tinted overlay of
  the changed regions (Pillow).
- **DOM** — normalized HTML line diff (added/removed/unified) + similarity.
- **HAR (network)** — new/removed **hosts**, new/removed requests, and status
  changes. New external hosts are the key security signal (injected scripts,
  trackers, exfil endpoints).
- **Verdict & tech** — malicious-verdict flips, new threat categories,
  added/removed technologies, final-URL/title/IP changes.
- **DNS** — added/removed **NS**, **MX**, **TXT**, **SPF**, and **DMARC**
  records between the two snapshots. Lookups run against the zone apex (found by
  walking up from the URL hostname), and a record type whose lookup failed on
  either side is skipped rather than raising a false alert.

A malicious verdict, a new threat category, or an **NS/MX change** (hijack /
mail-interception indicators) is **high**; new external hosts, a large
visual/DOM change, or an **SPF/DMARC change** is **medium**; minor changes
(including other TXT record churn) are **low**.

Dimensions a scanner does not capture (e.g. HAR for Site-Shot, screenshots for
GTI) are reported as unavailable rather than changed. For GTI, the verdict is
GTI's own assessment when present (otherwise any engine flagging the URL), and
the threat categories are what flagging engines called it plus named threats.
Scans from **different scanners** are compared on DNS only (see
[Scanners](#scanners)).

## Storage backends (local-first → GCP)

Nothing to change in code — just environment variables:

| | Local (default) | GCP |
|---|---|---|
| Metadata | `DATABASE_URL=sqlite+aiosqlite:///./data/...` | `DATABASE_URL=postgresql+asyncpg://...` |
| Blobs | `BLOB_BACKEND=local` | `BLOB_BACKEND=gcs`, `GCS_BUCKET=...` |

The Docker image ships with `asyncpg` and `google-cloud-storage` preinstalled, so
the same image runs both modes. See [`backend/requirements-gcp.txt`](backend/requirements-gcp.txt)
for local installs.

## Deploy to Cloud Run

See **[deploy/cloudrun.md](deploy/cloudrun.md)** for a full walkthrough (Cloud
Run + Cloud SQL + GCS + Cloud Scheduler, secrets, IAM).

## Testing

```bash
make test
# or: cd backend && .venv/bin/python -m pytest -q
```

The suite covers the diff engine (fixtures), the Cloudflare, Site-Shot and GTI
clients (mocked with `respx`, including polling, 429 and error paths), and the
full API end-to-end via the synthetic scanners.

## Project layout

```
backend/   FastAPI app (app/), tests/, requirements*.txt
  app/api/        routers: domains, scans, diffs, cron
  app/services/   scanner providers (cloudflare, siteshot, gti; registry in providers.py),
                  synthetic data, scanner lifecycle, differ, dns records
  app/storage/    BlobStore (local + GCS)
  app/{config,db,models,schemas,scheduler,main}.py
frontend/  React + TS + Vite + Tailwind SPA (built into dist/, served by the API)
Dockerfile · docker-compose.yml · Makefile · .env.example · deploy/
```

## Configuration

All options live in [`.env.example`](.env.example) with sane defaults
(scanner credentials, database URL, blob backend, scan interval, scheduler, cron
secret, port).

## Not in this iteration

User auth / multi-tenancy, change alerting (email/Slack/webhook), Alembic
migrations (uses `create_all`), and IaC (documented `gcloud` commands instead).
