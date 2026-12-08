# DocuSense AI Enterprise Update — Install Guide

This update is based on the **Security-Hardened Cross-Document** version of DocuSense AI, not the earlier basic MVP. Back up your project before replacing code.

## 1. Preserve existing data and secrets

Before applying this update, stop the app and copy the following to a secure backup location:

- `.env` and any mounted secrets;
- `docusense.db` (or the configured SQLite database);
- `uploads/` or `secure-volumes/uploads/`;
- `chroma_db/` or `secure-volumes/chroma_db/`;
- `backups/`, KMS ciphertexts and encryption key records.

Do not overwrite or regenerate existing encryption keys. Existing uploaded files and Chroma data are deliberately excluded from the ZIP packages.

## 2. Apply the patch

Extract `DocuSense_AI_Enterprise_Patch.zip` over the latest Security-Hardened Cross-Document project, preserving your `.env`, database, uploads, vector index, and secrets. Review changed environment examples and merge new settings into your secret store rather than replacing active secrets.

## 3. Development validation

For local development, use your existing environment and run:

```powershell
python -m pip install -r requirements.txt
python -m compileall -q .
python -m unittest discover -s tests -v
python app.py
```

The application uses SQLite only for single-node development. Production mode rejects SQLite and requires PostgreSQL and Redis.

## 4. Production deployment

Follow `DEPLOYMENT_PRODUCTION.md` from top to bottom. Provision managed PostgreSQL and Redis, KMS, Secrets Manager, encrypted persistent volumes, private object storage with Object Lock, TLS, private monitoring, ClamAV, workload identity and OIDC before setting `APP_ENV=production`.

Important operator-owned steps include:

- configure KMS-wrapped key ciphertexts in the approved secret store;
- configure IAM least-privilege policies and retention locks;
- verify encrypted volumes instead of merely setting the environment assertions;
- provision a real OIDC provider and pre-provision tenant users;
- migrate SQLite data using a backup and `migrate_to_postgres.py`, then compare row counts and file/vector integrity;
- configure Prometheus/Grafana access control and private network routes;
- test backup restore and audit export into immutable storage.

## 5. Analytics and graphs

Open **Analytics & Tracking** to view daily queries/uploads, upload success/failure/duplicate outcomes, average and p95 query latency, domain split, storage, citation coverage, top cited documents, security activity and recent ingestion outcomes. Use the period selector and Export CSV. The topic map is a keyword-frequency navigation aid over documents the signed-in user can access; it is not a verified clinical or financial knowledge graph.

## 6. MFA recovery codes

New MFA enrolments and regenerations display ten high-entropy one-time recovery codes. Store them in an approved password manager or secure offline location. The database stores only SHA-256 hashes. Each code is consumed once. Existing MFA users can generate an initial set from Security Settings after entering their current authenticator code.

## 7. Do not call it production-ready until

The full stack has been deployed and tested in the target environment, access isolation and recovery tests pass, external security testing is complete, and the organisation's privacy, legal, clinical/financial governance and regulatory owners approve the intended processing. A local syntax check is not a penetration test or compliance certification.
