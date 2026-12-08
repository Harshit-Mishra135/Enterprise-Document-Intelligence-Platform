# Production deployment checklist (operator-owned infrastructure)

This repository is a production-oriented reference deployment, not a hosted service or certification. Provision the infrastructure before setting `APP_ENV=production`.

## 1. Prerequisites

- Managed PostgreSQL and Redis are preferred for availability and patch management. The included Compose PostgreSQL/Redis services are a self-hosted single-host reference, not an HA architecture.
- A Secrets Manager JSON secret with `SECRET_KEY`, `DATABASE_URL`, `REDIS_URL`, `KMS_DATA_KEY_CIPHERTEXT_B64`, `KMS_FILE_KEY_CIPHERTEXT_B64`, and `KMS_IDENTIFIER_KEY_CIPHERTEXT_B64`. Add `GROQ_API_KEY`, `OIDC_CLIENT_SECRET`, `SMTP_PASSWORD` only when those integrations are explicitly approved.
- An IAM workload role scoped to the named secret, KMS key, audit Object Lock bucket and backup Object Lock bucket. Do not ship long-lived AWS access keys in `.env`.
- KMS key policies, rotation policy and recovery access; separate encryption purposes and keys.
- S3 Object Lock buckets with versioning and retention approved by your legal/security team.
- Encrypted persistent storage for PostgreSQL, Redis, Chroma, uploads, temporary processing and backups. `CHROMA_VOLUME_ENCRYPTED` and `PERSISTENT_VOLUMES_ENCRYPTED` are assertions, not encryption mechanisms.
- A real domain, TLS, restricted private networking, firewall policy, monitoring, alerting and incident-response contacts.

## 2. Local Compose secret files

For the included self-hosted Compose stack, create two random secret files (not committed):

```bash
mkdir -p secrets
umask 077
openssl rand -base64 48 > secrets/postgres_password.txt
openssl rand -base64 48 > secrets/redis_password.txt
```

Configure the Secrets Manager `DATABASE_URL` and `REDIS_URL` to use those exact passwords. URL-encode reserved characters in the credentials. Copy `.env.production.example` to `.env` and fill in all non-secret deployment values (domain, AWS region, KMS key ARN, S3 buckets, etc.). Compose mounts the password files into only their respective containers. App credentials and KMS ciphertexts are fetched at process startup from Secrets Manager.

The web and scheduler containers run as UID/GID `10001` with a read-only root filesystem. Create writable bind-mount directories and assign ownership before starting Compose:

```bash
install -d -o 10001 -g 10001 -m 0700 secure-volumes/uploads secure-volumes/chroma_db backups
```

The PostgreSQL and Redis data directories use named Docker volumes. Configure host/disk encryption for all persistent volumes and verify it before setting the volume-attestation flags to `true`.

The local Compose database/Redis services are not highly available. For an actual enterprise deployment, use managed database/cache services and set the URLs in Secrets Manager accordingly; deploy through ECS/EKS or your organisation's orchestrator with workload identity. The `/health` and `/ready` endpoints return only minimal status and are exempt from app-layer HTTPS redirection so container probes can call the private HTTP listener. Browser-facing routes still require HTTPS. `/internal/metrics` is also exempt for private-network scraping but rejects every request without the machine bearer token.

## 3. First deployment

1. Create the Secret Manager value and IAM role; test least-privilege retrieval from the workload.
2. Create KMS-wrapped app keys using `python kms_key_manager.py create-wrapped-keys` for a new installation. Put the resulting ciphertext values in Secrets Manager. Do not run this for an existing encrypted installation; use `wrap-existing-keys` with the exact original keys.
3. Configure S3 Object Lock and bucket versioning; ensure the application role can write with the exact retention settings and cannot bypass retention.
4. Verify all disks/volumes are encrypted before setting the volume-attestation values to `true`.
5. Configure OIDC and pre-provision users. Require MFA at the IdP; configure trusted claims.
6. Start the stack: `docker compose up -d --build`. The app readiness check fails until required dependencies are available.
7. Create the first tenant administrator only after provisioning the database and verifying key access.
8. Upload synthetic/public test documents first. Test role isolation, tenant isolation, citations, DLP, malware scan, backup and restore.
9. Configure the organisation's external metrics/logging pipeline; keep PHI/PII out of logs and analytics.

## 4. Operations

- Run the migration utility against a verified backup and compare SQLite/PostgreSQL row counts, file hashes and vector metadata before switching traffic.
- `ops_scheduler.py` runs encrypted backup and audit WORM export jobs separately from web request workers. Alert on scheduler exit, failures and backup age.
- Test restore from an off-site immutable backup at least quarterly (frequency should follow your approved RPO/RTO).
- Rotate OIDC, SMTP, LLM and database credentials using Secrets Manager; rotate KMS encryption keys using a tested re-encryption plan. Do not overwrite an encryption key used by existing ciphertext.
- Use CI scans as early warning only. Commission independent penetration testing, threat modelling, privacy impact assessment and regulatory/legal review before any production handling of patient/regulated financial information.

## 5. Analytics and monitoring

The in-app Analytics & Tracking dashboard can visualise document/query activity, response latency, upload success/failure/duplicate outcomes, storage by domain, citation coverage, top cited documents, audit categories and recent ingestion events. Upload analytics store outcome metadata only; they do not store file names or extracted PDF content. Historical upload-failure tracking starts when the `ingestion_events` table is introduced; older uploads are not retroactively classified.

The document-topic map uses term frequency from authorised indexed text. It is a navigational map, not a medical knowledge graph, financial entity network or validated causal relationship engine. Domain-specific charts (e.g., revenue trends, clinical outcome rates) must be built from structured extracted values with source-page evidence, validation and human review.

An aggregate-only Prometheus endpoint is available at `/internal/metrics`; protect it with the `METRICS_BEARER_TOKEN` secret and scrape it only over a private network. See `monitoring/README.md` and `monitoring/prometheus.yml` for Prometheus setup and `monitoring/grafana-dashboard.json` for a starter Grafana dashboard. The provided monitoring config is a template; configure private networking, datasource, Grafana SSO/RBAC, retention and alerts in your environment.
