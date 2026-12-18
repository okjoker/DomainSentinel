# Deploying DomainSentinel to GCP Cloud Run

This walks through a production deployment using **Cloud Run** + **Cloud SQL
(Postgres)** + **Cloud Storage** + **Cloud Scheduler**. The image is built so
that switching from the local-first defaults to the GCP backends is purely a
matter of environment variables (asyncpg and google-cloud-storage are already
baked into the image).

## 0. Prerequisites

```bash
export PROJECT_ID=your-project
export REGION=us-central1
gcloud config set project $PROJECT_ID
gcloud services enable run.googleapis.com sqladmin.googleapis.com \
  storage.googleapis.com cloudscheduler.googleapis.com \
  artifactregistry.googleapis.com secretmanager.googleapis.com
```

## 1. Cloud Storage bucket (artifacts)

```bash
export BUCKET=${PROJECT_ID}-domainsentinel
gcloud storage buckets create gs://$BUCKET --location=$REGION --uniform-bucket-level-access
```

## 2. Cloud SQL (Postgres) — optional but recommended

```bash
export INSTANCE_CONN=$PROJECT_ID:$REGION:domainsentinel-db

gcloud sql instances create domainsentinel-db --database-version=POSTGRES_16 \
  --tier=db-f1-micro --region=$REGION
gcloud sql databases create domainsentinel --instance=domainsentinel-db

# Generate a random password and hand it straight to Cloud SQL — it never
# needs to be typed or embedded in a deploy command.
export DB_PASSWORD=$(openssl rand -base64 24)
gcloud sql users create app --instance=domainsentinel-db --password="$DB_PASSWORD"
```

With the Cloud SQL connector attached to the service, the app connects over a
Unix socket. Store the **whole connection URL** as a secret rather than
passing it (and the password inside it) as a plaintext `--set-env-vars` value,
which would otherwise be visible via `gcloud run services describe` and in
Cloud Console to anyone with viewer access:

```bash
printf 'postgresql+asyncpg://app:%s@/domainsentinel?host=/cloudsql/%s' \
  "$DB_PASSWORD" "$INSTANCE_CONN" | gcloud secrets create ds-database-url --data-file=-
unset DB_PASSWORD
```

> Skipping Postgres? Leave `DATABASE_URL` on the SQLite default. Note the SQLite
> file lives on the container's ephemeral disk and is **lost on each cold start**,
> so Postgres is strongly recommended for anything beyond a demo.

## 3. Store secrets (Cloudflare token, cron secret)

```bash
echo -n "YOUR_CF_TOKEN" | gcloud secrets create cf-api-token --data-file=-
echo -n "$(openssl rand -hex 16)" | gcloud secrets create ds-cron-secret --data-file=-
```

Optional: to offer the Site-Shot or Google Threat Intelligence scanners, store
their keys the same way, add them to the secret-access loop in step 4, and to
`--set-secrets` in step 5 (`SITESHOT_API_KEY=ds-siteshot-key:latest`,
`GTI_API_KEY=ds-gti-key:latest`). Without a key that scanner shows as *not
configured* in the UI.

```bash
echo -n "YOUR_SITESHOT_KEY" | gcloud secrets create ds-siteshot-key --data-file=-
echo -n "YOUR_GTI_KEY" | gcloud secrets create ds-gti-key --data-file=-
```

## 4. Service account (least privilege)

Don't run on the default compute service account — it's often over-permissioned
project-wide. Create a dedicated one scoped to exactly what this service needs:

```bash
gcloud iam service-accounts create domainsentinel-run \
  --display-name "DomainSentinel Cloud Run runtime"

export RUNTIME_SA=domainsentinel-run@$PROJECT_ID.iam.gserviceaccount.com

gcloud storage buckets add-iam-policy-binding gs://$BUCKET \
  --member "serviceAccount:$RUNTIME_SA" --role roles/storage.objectAdmin

gcloud projects add-iam-policy-binding $PROJECT_ID \
  --member "serviceAccount:$RUNTIME_SA" --role roles/cloudsql.client

# Let it read the three secrets created above.
for s in cf-api-token ds-cron-secret ds-database-url; do
  gcloud secrets add-iam-policy-binding $s \
    --member "serviceAccount:$RUNTIME_SA" --role roles/secretmanager.secretAccessor
done
```

## 5. Build & deploy

```bash
gcloud run deploy domainsentinel \
  --source . \
  --region $REGION \
  --service-account $RUNTIME_SA \
  --allow-unauthenticated \
  --min-instances=1 \
  --add-cloudsql-instances $INSTANCE_CONN \
  --set-env-vars "CF_ACCOUNT_ID=YOUR_ACCOUNT_ID" \
  --set-env-vars "BLOB_BACKEND=gcs,GCS_BUCKET=$BUCKET" \
  --set-env-vars "SCHEDULER_ENABLED=false" \
  --set-secrets "CF_API_TOKEN=cf-api-token:latest,CRON_SECRET=ds-cron-secret:latest,DATABASE_URL=ds-database-url:latest"
```

Notes:
- `--min-instances=1` keeps an instance warm so in-flight scan polling (spawned
  as a background asyncio task on the request's instance — see
  `spawn_scan` in `backend/app/services/scanner.py`) completes promptly instead
  of being killed mid-poll if Cloud Run scales the instance down. With the
  external scheduler below you can drop this and scale to zero, but any scan
  triggered by a request that arrives just before scale-down can be cut short.
- `SCHEDULER_ENABLED=false` disables the in-process scheduler; Cloud Scheduler
  drives the tick instead (next step), which is the right model when Cloud Run
  may run multiple instances.
- `--allow-unauthenticated` makes every API route public except `/api/cron/tick`
  (protected by `CRON_SECRET`). If domains/scans data shouldn't be public, put
  this behind [Identity-Aware Proxy](https://cloud.google.com/iap) or drop
  `--allow-unauthenticated` and call it with an identity token instead.

## 6. Cloud Scheduler → /api/cron/tick

```bash
export URL=$(gcloud run services describe domainsentinel --region $REGION --format='value(status.url)')
export CRON_SECRET=$(gcloud secrets versions access latest --secret=ds-cron-secret)

gcloud scheduler jobs create http domainsentinel-tick \
  --location $REGION \
  --schedule "*/5 * * * *" \
  --uri "$URL/api/cron/tick" \
  --http-method POST \
  --headers "X-Cron-Secret=$CRON_SECRET"
```

The tick submits due rescans and advances any in-flight scans. Each domain's
rescan cadence comes from its severity tag (`high` daily, `medium` weekly, `low`
monthly); tune the cron schedule to taste (mind Cloudflare's URL Scanner rate
limits).

## 7. Verify

```bash
curl -s $URL/healthz
curl -s -X POST $URL/api/domains -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}'
```

Then open `$URL` in a browser for the dashboard.
