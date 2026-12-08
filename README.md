# DocuSense AI — Cross-Document RAG Workspace

DocuSense AI is a Flask-based research workspace for searching, comparing and citing evidence across uploaded PDF collections. It includes Finance and Healthcare domain routing, hybrid retrieval, reranking, multi-document synthesis, page-level citations, an evidence inspector and a security foundation.

> **Deployment status:** This code adds production-oriented security controls, but it is not a certified or independently audited enterprise application. Do not process real patient or regulated financial data until the production prerequisites in `SECURITY.md` are completed and approved.

## Main capabilities

- Multiple PDF upload per batch, page-preserving extraction, OCR fallback and chunking.
- Persistent ChromaDB embeddings, dense retrieval plus BM25, optional CrossEncoder reranking.
- Permission-aware retrieval: the backend derives allowed document IDs from the authenticated account; client-selected IDs can only narrow this scope.
- Cross-document answer synthesis, inline citation IDs and source filename/page metadata.
- Citation inspector that shows the extracted page text and highlights the retrieved passage. It does not render or highlight the original PDF page image.
- Finance/Healthcare query routing, conversation history, feedback, summaries and Markdown export.
- Analytics dashboard: daily upload/query activity, response latency, domain usage, citation coverage, top cited sources, indexing status and storage by domain.
- Permission-filtered document-topic map for exploring recurring terms across accessible documents. This is a keyword-derived navigation map, not a verified knowledge graph.
- User accounts, tenant isolation, private document ACLs, role/domain restrictions, TOTP MFA, revocable server-side sessions, CSRF protection, rate limits, audit events and security headers.
- Encrypted uploaded PDFs and selected SQLite text fields when independent Fernet keys are configured.
- PDF signature, extension, size and page-count checks; optional/required ClamAV scanning.
- Browser deterrents for print/copy shortcuts, focus-loss screen covering and per-user watermarking. Browser controls cannot guarantee prevention of operating-system screenshots or external capture.

## Roles

| Role | Permissions |
|---|---|
| `admin` | Manage users and tenant documents, grant document ACL access, query all tenant domains and view audit events. |
| `finance_analyst` | Upload and query Finance/General documents; delete documents they own. |
| `clinician` | Upload and query Healthcare/General documents; delete documents they own. |
| `auditor` | Read documents permitted by tenant/ACL rules and view audit events; no upload/delete. |

Uploads default to `Tenant` visibility. `Private` documents are visible only to their owner or explicitly ACL-granted users. The administrator can grant read/write access through the API.

## Local setup (Windows PowerShell; Python 3.11 or 3.12 recommended)

```powershell
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
python generate_security_keys.py
```

Copy the generated Fernet keys into `.env` as `DATA_ENCRYPTION_KEY` and `FILE_ENCRYPTION_KEY`, and the identifier key as `IDENTIFIER_HASH_KEY`. Generate a separate Flask secret:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Put it in `SECRET_KEY`. Set your own `GROQ_API_KEY` only after reviewing the LLM provider's data-processing terms. Never commit `.env` or share encryption keys. Back up keys separately from encrypted data. Losing a key makes corresponding encrypted information unrecoverable.

Create the first administrator (the script adopts legacy unscoped local documents/sessions into the first tenant):

```powershell
python bootstrap_admin.py
python app.py
```

Open `http://127.0.0.1:5000/login`. The administrator can create Finance analyst, Clinician, Auditor and Admin accounts in **Settings → Organisation access management**. Enable mandatory MFA with `REQUIRE_MFA=true` (recommended for deployments).

## Default upload limits

- 10 PDFs per batch (`MAX_FILES_PER_BATCH`).
- 25 MB per PDF (`MAX_UPLOAD_MB`).
- 100 MB total request (`MAX_BATCH_UPLOAD_MB`).
- 500 PDF pages per file (`MAX_PDF_PAGES`).

Adjust values after load and parser-security testing; do not increase them blindly.

## API routes

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Basic health endpoint. |
| GET | `/login` | Login page. |
| POST | `/api/auth/login` | Password sign-in. |
| POST | `/api/auth/mfa/verify` | TOTP sign-in verification. |
| POST | `/api/auth/logout` | End session. |
| GET/POST | `/api/admin/users` | Admin list/create users. |
| PATCH | `/api/admin/users/<id>/status` | Activate/deactivate user. |
| POST | `/api/admin/documents/<id>/acl` | Grant document access to a tenant user. |
| DELETE | `/api/admin/documents/<id>/acl/<user_id>` | Revoke document access from a tenant user. |
| POST | `/api/admin/users/<id>/revoke-sessions` | Revoke all active sessions for a user. |
| GET | `/api/audit` | Admin/auditor audit feed. |
| GET | `/api/documents` | List accessible documents. |
| POST | `/api/upload` | Upload one PDF. |
| POST | `/api/upload/batch` | Upload multiple PDFs. |
| DELETE | `/api/documents/<id>` | Delete an accessible document (owner/admin restrictions). |
| POST | `/api/query` | Authenticated RAG query; streaming by default. |
| GET | `/api/source-chunk` | Retrieve an authorised cited passage. |
| GET | `/api/sessions` | List/create owned conversations. |
| GET | `/api/sessions/<id>/messages` | Read messages for an owned conversation. |
| GET | `/api/export/<id>` | Export an owned conversation. |

All state-changing API requests require `X-CSRF-Token`; the frontend adds it automatically.

## Production deployment

For local development use `.env.example`. For a production-oriented deployment, copy `.env.production.example` to `.env`, configure the Secrets Manager secret and IAM workload role, create the local Compose secret files if using self-hosted Compose, then follow `DEPLOYMENT_PRODUCTION.md`. Read `SECURITY.md` completely before deployment. Production mode intentionally fails closed unless it has encryption keys, mandatory MFA, real `TRUSTED_HOSTS`, PostgreSQL, Redis, Secrets Manager (when `REQUIRE_SECRETS_MANAGER=true`), a working ClamAV daemon, encrypted persistent volumes and configured immutable audit/backup buckets. Use Gunicorn behind a trusted TLS reverse proxy; do not expose Flask's built-in server. The `ops-scheduler` service runs encrypted backups and exports hash-chained audit records to an S3 Object Lock bucket on configurable intervals. Configure workload IAM roles; do not use long-lived AWS access keys.

A local SQLite database, environment-variable key storage, regex-only PII masking and prompt-level injection defences are not sufficient by themselves for regulated enterprise deployment. This release adds PostgreSQL, Redis distributed rate limiting, AWS Secrets Manager loading, KMS key wrapping, encrypted backups, Object Lock audit export, OIDC SSO hooks, DLP readiness checks, health/readiness endpoints and a tracking dashboard. You still need to provision managed infrastructure, verify disk encryption and IAM, configure your own identity provider and buckets, run end-to-end/integration/penetration tests, set recovery objectives, and obtain privacy/compliance/legal approval for the actual deployment and data flows.

## Security and screenshot controls

The frontend intercepts common shortcuts (PrintScreen when the event is delivered to the page, Ctrl/Cmd+P/S/U, common DevTools combinations, and selected OS capture combinations), disables context menu and copying from rendered content, applies a print stylesheet, obscures the workspace on focus loss and adds an account watermark. **A website cannot reliably disable OS-level screenshots, screen recording, Snipping Tool/OS capture, remote desktop capture, browser extensions or an external camera.** For stricter controls, use managed devices, endpoint DLP and VDI/remote application delivery.

## Analytics & visualisations

Open **Analytics & tracking** in the app. Metrics are restricted to the signed-in user’s accessible documents and activity; Admin/Auditor roles can see tenant-scoped views according to role policy. Charts include uploads vs queries over time, mean response latency, documents and queries by domain, index status, storage by domain, top cited documents, audit event categories and a document-topic map. A zero on a chart means no event was recorded in that period; it does not mean a model passed a clinical or financial quality test.

The topic map is built from frequent terms in accessible indexed chunks. It is a browsing aid, not an entity-resolution graph or a factual relationship assertion. For verified finance/healthcare charts (e.g. revenue trends or guideline recommendation changes), only render values extracted with page-level evidence and a human validation workflow; do not create charts from unverified LLM-generated numbers.

## Operations

- Set `SECRETS_MANAGER_SECRET_ID` and grant the workload IAM role `secretsmanager:GetSecretValue`; the secret must be a JSON object containing `SECRET_KEY`, `DATABASE_URL`, `REDIS_URL`, KMS-wrapped encryption-key ciphertexts and configured provider secrets.
- Use `python kms_key_manager.py create-wrapped-keys` only for a new environment. Use `wrap-existing-keys` to preserve an existing encrypted installation. Never replace keys without a planned re-encryption/rotation procedure.
- Run `python migrate_to_postgres.py` with the exact existing encryption keys and `SOURCE_SQLITE_PATH` set; back up first and verify table counts, file SHA-256 values, vectors, users and citations before cutover. Use `--copy-files` to copy and encrypt original PDFs. Move Chroma separately to an encrypted persistent volume.
- Run `python backup.py` for a one-off backup. `ops-scheduler.py` runs scheduled encrypted backups and audit exports. Test restore using a separate staging environment with `python restore_backup.py <backup-file> --confirm-restore`.
- Set volume encryption attestation variables only after the underlying cloud disk/volume encryption has been independently verified.
- `/health` is a liveness endpoint, `/ready` is a dependency readiness check, and `/api/admin/ops/health` is available to administrators for component status. Run `pip install -r requirements-dev.txt` to install CI/security scan tools locally.

## Tests

After installing requirements:

```powershell
python -m unittest discover -s tests -v
```

The included tests cover domain helpers, chunking, retrieval scope fail-closed behaviour, cross-document coverage, citation evidence, tenant/domain/ACL isolation, session ownership and selected encrypted database fields. They do not replace end-to-end, infrastructure or penetration testing.

## Analytics and visual tracking

The Analytics & Tracking page includes daily query and upload trends, failed/duplicate upload outcomes, response latency, domain distribution, storage by domain, citation coverage, top cited documents, audit-event categories, recent upload outcomes, and a permission-filtered document-topic map. The analytics export button downloads aggregated CSV values. Failure and duplicate upload history is recorded from the version that introduces the `ingestion_events` table; older events are not reconstructed.

The topic map is a frequency-based navigation aid over authorised document chunks, not a validated entity graph. Financial and clinical charts should only be added from typed, validated extraction results with page-level evidence.

Optional Prometheus and Grafana starter configuration is under `monitoring/`. `/internal/metrics` is aggregate-only and requires a machine bearer token; scrape it from a private monitoring network.


## MFA recovery codes

When MFA is enrolled or recovery codes are regenerated, ten high-entropy one-time recovery codes are displayed once. Only SHA-256 hashes are persisted; successful use atomically marks a code as spent. Regenerating codes revokes the previous set. Users must store them in an approved password manager or secure offline location. If an existing user enrolled MFA before recovery codes were introduced, they can generate a set from Security Settings after entering a valid authenticator code.
