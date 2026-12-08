# DocuSense AI — Security and deployment guide

## Honest deployment status

This release adds a **production-oriented security foundation** to the Flask application. It is not a security certification and must not be described as fully industry-ready, HIPAA-compliant, DPDP-compliant, RBI-compliant, or penetration-tested. Regulated deployment requires the infrastructure, operational controls and independent review listed in **Required before production** below.

The browser can deter ordinary copying/printing shortcuts and obscure the UI when focus is lost. A website **cannot reliably block operating-system screenshots, the Windows Snipping Tool, macOS screenshots, browser/OS capture APIs, a second camera, or a privileged user**. See *Screenshot and print deterrence*.

## Security controls implemented in this codebase

- Sign-in using email and scrypt password hashes; 12+ character passwords with upper/lowercase, number and symbol requirements.
- HttpOnly/Secure/SameSite cookie with a random opaque session ID; the token hash, user/tenant binding, CSRF hash, expiry and revocation status are checked in a server-side session registry on every authenticated request. Idle expiry is configurable.
- CSRF token required for every state-changing request, including sign-in.
- Role-based access: `admin`, `finance_analyst`, `clinician`, and read-only `auditor`.
- Organisation/tenant-scoped document access; document-level `Tenant` or `Private` visibility; explicit document ACL grants.
- The RAG retrieval function fails closed without an authorised document-ID list. Client-supplied document IDs can only narrow access, not expand it; requests naming inaccessible document IDs are rejected rather than silently broadened.
- Conversation, citation, export and source-page requests are checked against the signed-in user's tenant and account.
- Optional TOTP authenticator MFA; `REQUIRE_MFA=true` forces first-time enrollment at sign-in.
- Server-side revocable sessions (including administrator ability to revoke all sessions for a user), Redis-backed shared rate limits in production, and hashed rate-limit identifiers / failed-login email and IP values. SQLite rate buckets are development-only.
- Audit events for sign-in, document upload/deletion, queries (document IDs only), source inspection, exports, feedback, MFA and admin actions; audit IP identifiers and rate-limit/login identifiers are keyed pseudonyms rather than raw IP/email values.
- PDF filename/extension and `%PDF-` signature checks, per-file/total size and page-count limits, private upload directory permissions, and an optional required ClamAV scan.
- Fernet encryption for newly uploaded source PDFs when `FILE_ENCRYPTION_KEY` is configured.
- Fernet encryption for chat messages, citations, summaries and query-log text fields when `DATA_ENCRYPTION_KEY` is configured. Legacy plaintext rows are migrated when the application starts with the key set.
- Basic pattern-based masking of labelled medical-record IDs, labelled bank-account/policy IDs, DOB, PAN, Aadhaar-like, phone, email and Luhn-valid card-number patterns at the LLM prompt boundary. This is not complete PII detection or de-identification.
- Security headers: per-response nonce-based CSP for inline scripts/styles (style attributes remain allowed for this UI), frame denial, MIME sniffing protection, strict referrer policy, permissions policy, no-store API responses and HSTS in production.
- Browser-level deterrence for context menu, copy/cut, common print/save/view-source/devtools shortcuts, PrintScreen key events, print stylesheet, focus-loss screen cover and an account-specific watermark. Browser speech recognition is disabled by default in all environments because the browser may transmit audio to its speech provider. These are not a security boundary.

## First-time setup (Windows PowerShell)

Use Python 3.11 or 3.12. Extract this project, then:

```powershell
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate two distinct encryption keys:

```powershell
python generate_security_keys.py
```

Copy the generated `DATA_ENCRYPTION_KEY`, `FILE_ENCRYPTION_KEY` and `IDENTIFIER_HASH_KEY` values into `.env`. Set `LLM_DATA_PROCESSING_APPROVED=true` only after reviewing Groq (or the configured remote provider) data handling and only when the documents may legally be sent to that provider. A local model endpoint at `localhost`/`127.0.0.1`/`::1` does not require this external-provider approval. Generate a separate Flask session secret:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Put that value in `SECRET_KEY`. Keep `.env` and all keys out of Git, email, screenshots and source control. Back up keys separately from the encrypted data. **If an encryption key is lost, encrypted PDFs and database fields cannot be recovered.**

Create the first administrator (the script refuses to create a second bootstrap admin):

```powershell
python bootstrap_admin.py
```

The migration assigns legacy documents, conversations and logs to this first administrator's tenant. Then start the application:

```powershell
python app.py
```

Open `http://127.0.0.1:5000/login`. Sign in as the bootstrap admin. Use **Settings → Organisation access management** to create accounts. Use **Settings → Multi-factor authentication** to enroll an authenticator. To require MFA for all users, set `REQUIRE_MFA=true`; users without MFA will be required to enroll during sign-in.

When encryption keys are present, application startup encrypts supported legacy chat/query/feedback/summary fields and migrates existing unencrypted uploaded PDFs to encrypted files. Take a full offline backup before performing this migration. The migration does not encrypt the Chroma vector database.

## ClamAV upload scanning

Install and run ClamAV (`clamd` service and `clamdscan` command) on the server. Set `ENABLE_CLAMAV=true` to scan uploads. Production mode requires `REQUIRE_MALWARE_SCAN=true`; if the scanner is missing or unavailable, the app blocks the upload. A positive detection blocks ingestion. Keep the antivirus signatures updated.

## Production deployment gates

Do not set `APP_ENV=production` until all of these are true:

1. Use a supported production WSGI server (for example Gunicorn on Linux) behind a correctly configured HTTPS reverse proxy/load balancer. Never expose Flask's development server directly to the internet.
2. Set `APP_ENV=production`, a strong random `SECRET_KEY`, `DATA_ENCRYPTION_KEY`, `FILE_ENCRYPTION_KEY`, `IDENTIFIER_HASH_KEY`, `REQUIRE_MFA=true`, `REQUIRE_MALWARE_SCAN=true`, `CHROMA_VOLUME_ENCRYPTED=true`, `FLASK_DEBUG=false`, and `TRUSTED_HOSTS` to explicit actual hostnames (wildcards are rejected).
3. Set `TRUST_PROXY=true` only when exactly one trusted reverse-proxy hop is configured. Do not trust arbitrary client-supplied `X-Forwarded-*` headers. Production mode requires this trusted proxy configuration.
3a. Review and approve the selected model provider's data-processing, retention, region, model-training and contractual terms, then set `LLM_DATA_PROCESSING_APPROVED=true`. Production startup fails closed until this approval is explicit. Keep `ENABLE_BROWSER_VOICE=false` unless browser speech processing has also been assessed and `BROWSER_VOICE_PROCESSING_APPROVED=true` is set.
4. Configure and verify encryption for the Chroma persistence directory, SQLite database, backups, swap and server volumes using OS/cloud disk encryption. `CHROMA_VOLUME_ENCRYPTED=true` is a deployment attestation required by this app; it does not verify the disk itself.
5. Use a secrets manager/KMS and a documented key rotation/recovery process. The example uses environment variables for local setup, not as an enterprise secrets-management solution.
6. Set `DATABASE_URL` to PostgreSQL and `REDIS_URL` to a shared Redis service for production. The code includes PostgreSQL pooling and Redis-backed distributed rate limiting; SQLite remains appropriate only for local, single-node development. The included Compose PostgreSQL/Redis containers are single-host examples, not high availability.
7. Review the LLM provider's data processing, retention, region, model-training and healthcare/business associate terms. The app sends retrieved document context to the configured Groq-compatible API after basic pattern redaction only after the explicit `LLM_DATA_PROCESSING_APPROVED=true` setting is set. Do not send PHI or regulated financial secrets unless the provider, contract, deployment region and workflow are explicitly approved for that data. For PHI, use a provider/service covered by the required agreements (such as an applicable BAA) or a properly secured local model.
8. Complete threat modelling, code review, dependency/SAST scanning, DAST, penetration testing, backup-restore drills, incident response exercises and legal/compliance review. Keep audit logs in an append-only/immutable central log service in production.
9. The interface currently loads a pinned Lucide icon script from unpkg. Before processing regulated data, self-host the pinned asset under the application origin (or add verified Subresource Integrity and a tightly managed supply-chain process), then remove the third-party script origin from CSP. External Google Fonts requests have been removed.

Example production environment additions:

```env
APP_ENV=production
FLASK_DEBUG=false
COOKIE_SECURE=true
TRUSTED_HOSTS=your-real-hostname.example
TRUST_PROXY=true
REQUIRE_MFA=true
REQUIRE_MALWARE_SCAN=true
ENABLE_CLAMAV=true
CHROMA_VOLUME_ENCRYPTED=true
LLM_DATA_PROCESSING_APPROVED=true
ENABLE_BROWSER_VOICE=false
```

Tenant storage quota defaults to 10 GiB and is configurable with `MAX_TENANT_STORAGE_MB`. Production requests fail closed if Redis is unavailable; configure managed Redis and centralised audit exports before scaling out.

## Account recovery and credential controls

Users can change their password after entering the current password. Password changes revoke all active sessions for that user. Administrators can disable accounts, revoke sessions, and reset a user's MFA enrollment; the affected user must enroll a new authenticator at the next sign-in when MFA is mandatory. Self-service email password reset and OIDC login are implemented. OIDC users must be pre-provisioned by an administrator; SAML, SCIM/deprovisioning sync and delegated tenant administration are not included. TOTP MFA issues ten one-time recovery codes; only their SHA-256 hashes are stored, each code is atomically consumed once, codes are displayed only when generated, and rotation invalidates the previous set. Users should store codes in an approved password manager or secure offline location. Configure and test the organisation identity provider and account-recovery process before regulated deployment.

Sessions have a 30-minute idle timeout by default and an 8-hour absolute lifetime (`SESSION_LIFETIME_MINUTES`, `MAX_SESSION_HOURS`). Rate limits cover login attempts, MFA challenges, password changes, uploads and RAG queries. Production uses the shared Redis limiter; local development falls back to SQLite.

## Role model

- **admin**: manage users, tenant documents and ACL grants; query all domains in the tenant.
- **finance_analyst**: upload/query Finance and General documents; delete only documents they own.
- **clinician**: upload/query Healthcare and General documents; delete only documents they own.
- **auditor**: read/search accessible tenant documents and view the audit feed; no upload or delete.

Uploads default to `Tenant` visibility (shared within the same tenant subject to role/domain filters). `Private` documents are visible only to their owner or an explicitly ACL-granted user; admins can manage all tenant documents. Admins create accounts within their tenant. OIDC login is supported for pre-provisioned accounts; automated identity lifecycle provisioning (SCIM), SAML and delegated multi-tenant administration are not included.

## Screenshot and print deterrence — limitations

The web app also sets a `Permissions-Policy` denying browser display-capture APIs (`display-capture=()`) and disables microphone permission in production by default. This does not affect OS-level screenshots.

The frontend attempts to:

- intercept `PrintScreen`, Ctrl/Cmd+P, Ctrl/Cmd+S, Ctrl/Cmd+U, F12 and common Ctrl/Cmd+Shift+I/J/C shortcuts;
- disable context menus and copy/cut from rendered content;
- apply a print stylesheet that hides workspace contents;
- hide the interface while the browser window loses focus or the tab becomes hidden;
- display an account-specific visible watermark.

These controls are **deterrents only**. Modern browsers intentionally do not give websites reliable control over OS screenshot hotkeys, screen recording, the Snipping Tool, browser extensions, developer tools already opened, remote desktop capture or external cameras. Key events may not reach the page at all. They can also vary across browsers/operating systems. Never promise a user or regulator that a browser-only application disables screenshots.

For stricter data-loss prevention, consider managed endpoints with DLP, virtual desktop infrastructure/remote application delivery, conditional access, watermarking at the document-rendering layer, endpoint policies, and contractual monitoring. Even those controls cannot prevent photographing a screen with another device.

## Important technical limitations still requiring work

- **Chroma stores document text and embeddings in its persistence directory.** Fernet is applied to uploaded source PDFs and selected SQLite text fields, not the Chroma database files. Use verified encrypted volumes and encrypted backups; consider a managed vector service with encryption and private networking for production.
- SQLite schema/metadata and some audit metadata are not field-encrypted. Encrypt the database and backup volumes; move to a managed DB/KMS for production.
- PII masking is regex-based (including labelled medical record IDs, labelled bank account IDs, Aadhaar/PAN patterns, emails, phones and valid Luhn card numbers) and will miss many identifiers or potentially mask a number that matters. It is not certified DLP and does not guarantee de-identification.
- Prompt-injection protection is prompt-level instruction plus bounded data-only retrieval. It is not a perfect detector; test malicious PDF samples and never give the LLM broad tools or secrets.
- The RAG answer verifier remains heuristic; it is not a certified clinical/financial validation mechanism.
- TOTP MFA, one-time hashed recovery codes and self-service email password reset are implemented. Existing MFA users should generate their first recovery-code set in Security Settings. SAML and SCIM/automated identity lifecycle management still require implementation and operational review.
- Audit rows include IP/user-agent metadata for investigation and are append-oriented at the application level. PostgreSQL/SQLite storage alone is not tamper-proof against a database administrator; configure the included S3 Object Lock export and immutable central logging, then verify retention and restore procedures.
- No independent penetration test or compliance audit has been performed on this project.

## Screenshot/security test checklist

- Try sign-in with invalid passwords repeatedly: after configured failures the account/IP should be temporarily locked.
- Call `/api/documents` without a cookie: it must return 401.
- Attempt a POST without `X-CSRF-Token`: it must return 400.
- Create two users in one tenant, upload a `Private` PDF as one user, and verify the other cannot see, query, cite, export or delete it unless an ACL grant exists.
- Create a Finance analyst and Clinician; verify each cannot retrieve the other domain's documents.
- Upload a renamed non-PDF file: it must be rejected by signature validation.
- With ClamAV enabled, test with the standard EICAR test file renamed `.pdf` (the signature check should reject it before scanning; use the scanner's own test workflow to verify the service integration separately).
- Enable MFA and verify login requires a current authenticator code.
- Test Ctrl/Cmd+P, Ctrl/Cmd+S and PrintScreen on the target browsers, while remembering these do not prove OS screenshot blocking.
- Verify HTTPS, HSTS, Secure cookies, CSP and `no-store` response headers on the real deployment domain.


## Production operations added in this release

- PostgreSQL connection pooling is selected by `DATABASE_URL`; SQLite is a local/single-node mode only. Run the migration utility on a backed-up copy and validate every source file hash and vector index before cutover. OIDC SSO, Redis rate limiting, KMS key wrapping, encrypted backups, Object Lock audit export and the Prometheus bearer-token endpoint are available when correctly configured.
- Redis provides atomic shared rate limiting across Gunicorn workers. If Redis becomes unavailable in production, protected requests fail closed.
- `runtime_secrets.py` retrieves an allow-listed JSON secret from AWS Secrets Manager using workload identity. Secret values are never logged. Grant only `secretsmanager:GetSecretValue` for the named secret and KMS decrypt permissions for the configured KMS key.
- KMS-wrapped encryption keys are loaded before database and storage modules. Existing ciphertext requires the exact original Fernet keys until a planned, tested re-encryption rotation is complete.
- Backups are encrypted locally before optional S3 upload; production upload requires S3 versioning and Object Lock. `ops_scheduler.py` schedules backups and audit-ledger exports. Restore into an isolated environment first.
- CI includes static analysis and dependency/container vulnerability checks. Passing automated scans is not a penetration test and does not establish compliance.
- The analytics dashboard exposes permission-filtered operational data. The document-topic graph is generated from recurring words and is not an ontology, verified entity graph or causal map.

## Screenshot and screen-recording limitation

JavaScript keyboard interception, print styles, blur overlays, clipboard/context-menu restrictions and visible watermarks are deterrents only. Browsers cannot reliably prevent OS-level PrintScreen, Snipping Tool, macOS capture, screen recording, remote desktop capture, browser extensions or external cameras. Sensitive deployments require managed endpoint DLP, device policy, VDI/remote display controls and appropriate access terms. Never rely on front-end screenshot blocking as a confidentiality boundary.


## Analytics and monitoring privacy

The in-app dashboard scopes data to documents and activity the signed-in user can access. Ingestion outcome analytics store only status, domain, file size, page/chunk counts and timestamp; they deliberately do not store original filenames, extracted text or upload errors. The Prometheus `/internal/metrics` endpoint returns aggregate counts and mean latency only and requires a separate bearer token. Keep it on a private monitoring network and rotate the token.

The document-topic map is a navigational aid derived from authorised chunk terms after sensitive-text screening; it is not a verified financial or clinical knowledge graph. Validate any downstream charts that represent clinical or financial facts against original evidence and human review.
