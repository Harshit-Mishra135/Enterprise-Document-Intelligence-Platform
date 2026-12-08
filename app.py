"""DocuSense AI application with authentication, RBAC and tenant-safe RAG APIs.

Development: python app.py
Production: run wsgi:app under Gunicorn behind a TLS reverse proxy. See SECURITY.md.
"""
from __future__ import annotations
import json, os, re, shutil, subprocess, tempfile, time, uuid, hashlib, hmac, smtplib
from pathlib import Path
from email.message import EmailMessage
from urllib.parse import quote
from typing import Any
from functools import wraps

from dotenv import load_dotenv
load_dotenv()
from runtime_secrets import load_runtime_secrets
load_runtime_secrets()
from kms_key_manager import load_kms_managed_keys
load_kms_managed_keys()
from flask import Flask, Response, jsonify, render_template, request, session, redirect, url_for, g, stream_with_context
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix

import database
from domain_intelligence import classify_domain
from ingestion import extract_pdf_pages, recursive_chunk_text, sha256_file
from rag_engine import (
    delete_document_vectors, evidence_check, generate_answer, get_page_chunks,
    get_chunk_evidence, index_document_chunks, prepare_query, stream_answer, summarize_text,
)
from security import configure_security, current_user, roles_required, audit
from secure_storage import encrypt_file
from analytics_service import build_analytics, build_knowledge_map
from distributed_services import health as infrastructure_health

BASE_DIR=Path(__file__).resolve().parent
UPLOAD_DIR=Path(os.getenv("UPLOAD_DIR",str(BASE_DIR/"uploads"))).resolve()
MAX_UPLOAD_MB=max(1,int(os.getenv("MAX_UPLOAD_MB","25")))
MAX_BATCH_UPLOAD_MB=max(MAX_UPLOAD_MB,int(os.getenv("MAX_BATCH_UPLOAD_MB","100")))
MAX_FILES_PER_BATCH=max(1,int(os.getenv("MAX_FILES_PER_BATCH","10")))
MAX_PDF_PAGES=max(1,int(os.getenv("MAX_PDF_PAGES","500")))
MAX_UPLOAD_BYTES=MAX_UPLOAD_MB*1024*1024
MAX_TENANT_STORAGE_BYTES=max(MAX_UPLOAD_BYTES,int(os.getenv("MAX_TENANT_STORAGE_MB","10240"))*1024*1024)

app=Flask(__name__,template_folder="templates")
app.config["MAX_CONTENT_LENGTH"]=MAX_BATCH_UPLOAD_MB*1024*1024
configure_security(app)
OIDC_ENABLED=os.getenv("OIDC_ENABLED","false").lower() in {"1","true","yes"}
oidc_client=None
if OIDC_ENABLED:
    required_oidc=("OIDC_DISCOVERY_URL","OIDC_CLIENT_ID","OIDC_CLIENT_SECRET")
    missing=[k for k in required_oidc if not os.getenv(k,"").strip()]
    if missing: raise RuntimeError("OIDC is enabled but required settings are missing: "+", ".join(missing))
    try:
        from authlib.integrations.flask_client import OAuth
        oauth=OAuth(app)
        oauth.register(name="enterprise",client_id=os.getenv("OIDC_CLIENT_ID"),client_secret=os.getenv("OIDC_CLIENT_SECRET"),
            server_metadata_url=os.getenv("OIDC_DISCOVERY_URL"),client_kwargs={"scope":"openid email profile","code_challenge_method":"S256"})
        oidc_client=oauth.create_client("enterprise")
    except ImportError as exc:
        raise RuntimeError("OIDC login requires Authlib. Install requirements.txt.") from exc
if os.getenv("TRUST_PROXY", "false").lower() in {"1", "true", "yes"}:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
database.init_db()
# Remove abandoned plaintext upload buffers left by an interrupted worker.
try:
    if UPLOAD_DIR.exists():
        stale_before=time.time()-3600
        for stale in list(UPLOAD_DIR.glob(".*.upload.tmp")) + list(UPLOAD_DIR.glob(".*.upload.tmp.pdf")):
            try:
                if stale.is_file() and stale.stat().st_mtime < stale_before: stale.unlink(missing_ok=True)
            except OSError: pass
except OSError:
    app.logger.warning("Could not inspect stale upload buffers; verify upload-directory permissions.")
# Migrate old local plaintext history and uploaded files when encryption keys are supplied.
try:
    migrated_fields = database.encrypt_legacy_content()
    if migrated_fields:
        app.logger.info("Encrypted %s legacy database fields.", migrated_fields)
    if os.getenv("FILE_ENCRYPTION_KEY", "").strip():
        for legacy_doc in database.get_all_document_records():
            old_path = Path(legacy_doc.get("file_path") or "")
            if old_path.is_file() and old_path.suffix.lower() != ".enc":
                new_path = old_path.with_name(old_path.name + ".enc")
                encrypt_file(old_path, new_path)
                database.update_document_file_path(legacy_doc["id"], str(new_path))
                app.logger.info("Encrypted legacy source file for document %s", legacy_doc["id"])
except Exception:
    app.logger.exception("Security data migration failed")
    if os.getenv("APP_ENV", "development").lower() in {"prod", "production"}:
        raise

if os.getenv("APP_ENV","development").lower() in {"prod","production"}:
    try:
        import argon2  # noqa: F401
    except ImportError as exc:
        raise RuntimeError("Production requires argon2-cffi for Argon2id password hashing.") from exc
    try:
        from privacy import assert_dlp_ready
        assert_dlp_ready()
    except Exception as exc:
        raise RuntimeError("Production requires a working local Presidio DLP pipeline and successful canary test.") from exc
    if not os.getenv("DATABASE_URL", "").startswith(("postgres://", "postgresql://")):
        raise RuntimeError("Production requires DATABASE_URL pointing to PostgreSQL; SQLite is single-node evaluation only.")
    if os.getenv("SSO_ONLY","false").lower() in {"1","true","yes"} and not OIDC_ENABLED:
        raise RuntimeError("SSO_ONLY=true requires OIDC_ENABLED=true and a configured identity provider.")
    if not os.getenv("REDIS_URL", "").strip():
        raise RuntimeError("Production requires REDIS_URL for distributed rate limiting.")
    if not os.getenv("KMS_KEY_ID", "").strip() or not os.getenv("KMS_DATA_KEY_CIPHERTEXT_B64", "").strip() or not os.getenv("KMS_FILE_KEY_CIPHERTEXT_B64", "").strip() or not os.getenv("KMS_IDENTIFIER_KEY_CIPHERTEXT_B64", "").strip():
        raise RuntimeError("Production requires KMS_KEY_ID and KMS-wrapped data/file keys. See kms_key_manager.py.")
    for key in ("DATA_ENCRYPTION_KEY","FILE_ENCRYPTION_KEY","IDENTIFIER_HASH_KEY"):
        if not os.getenv(key," ").strip():
            raise RuntimeError(f"Production requires {key}. Generate the required keys/secrets with generate_security_keys.py; see SECURITY.md.")
    if os.getenv("REQUIRE_MFA","false").lower() not in {"1","true","yes"}:
        raise RuntimeError("Production requires REQUIRE_MFA=true.")
    if not os.getenv("TRUSTED_HOSTS", "").strip() or "*" in os.getenv("TRUSTED_HOSTS", ""):
        raise RuntimeError("Production requires TRUSTED_HOSTS with explicit real public hostnames; wildcards are not allowed.")
    if os.getenv("TRUST_PROXY", "false").lower() not in {"1","true","yes"}:
        raise RuntimeError("Production requires TRUST_PROXY=true when running behind the documented single trusted TLS reverse-proxy hop.")
    from urllib.parse import urlparse
    llm_host=(urlparse(os.getenv("GROQ_BASE_URL","https://api.groq.com/openai/v1")).hostname or "").lower()
    llm_is_local=llm_host in {"localhost","127.0.0.1","::1"}
    if not llm_is_local and os.getenv("LLM_DATA_PROCESSING_APPROVED", "false").lower() not in {"1","true","yes"}:
        raise RuntimeError("Before production with an external LLM, explicitly review and approve its data processing, retention, region and contractual terms; then set LLM_DATA_PROCESSING_APPROVED=true. Or configure an approved local model endpoint.")
    if os.getenv("ENABLE_BROWSER_VOICE","false").lower() in {"1","true","yes","on"} and os.getenv("BROWSER_VOICE_PROCESSING_APPROVED","false").lower() not in {"1","true","yes"}:
        raise RuntimeError("Browser voice input may send audio to a third-party speech provider. Review its data terms and set BROWSER_VOICE_PROCESSING_APPROVED=true, or leave ENABLE_BROWSER_VOICE=false.")
    if os.getenv("REQUIRE_MALWARE_SCAN","false").lower() not in {"1","true","yes"}:
        raise RuntimeError("Production requires REQUIRE_MALWARE_SCAN=true and a working ClamAV clamdscan service.")
    clamd_host=os.getenv("CLAMD_HOST", "").strip()
    if clamd_host:
        try:
            import pyclamd
            scanner=pyclamd.ClamdNetworkSocket(host=clamd_host, port=int(os.getenv("CLAMD_PORT","3310")), timeout=5)
            if not scanner.ping(): raise RuntimeError("ClamAV ping returned no response.")
        except Exception as exc:
            raise RuntimeError("Production requires a healthy ClamAV TCP service.") from exc
    else:
        scanner=shutil.which("clamdscan")
        if not scanner:
            raise RuntimeError("Production requires clamdscan installed or CLAMD_HOST configured.")
        try: ping=subprocess.run([scanner,"--ping=1"],capture_output=True,text=True,timeout=10)
        except Exception as exc: raise RuntimeError("Production ClamAV scanner health check failed.") from exc
        if ping.returncode != 0: raise RuntimeError("Production requires a healthy clamd service; clamdscan --ping=1 failed.")
    if os.getenv("CHROMA_VOLUME_ENCRYPTED", "false").lower() not in {"1","true","yes"}:
        raise RuntimeError("Production requires CHROMA_VOLUME_ENCRYPTED=true after configuring encryption for the Chroma data volume and backups.")
    if os.getenv("PERSISTENT_VOLUMES_ENCRYPTED", "false").lower() not in {"1","true","yes"}:
        raise RuntimeError("Production requires PERSISTENT_VOLUMES_ENCRYPTED=true only after verifying host/cloud encryption for PostgreSQL, Redis, uploads, backups and TLS volumes.")
    audit_bucket=os.getenv("AUDIT_WORM_BUCKET", "").strip()
    if not audit_bucket:
        raise RuntimeError("Production requires AUDIT_WORM_BUCKET for central tamper-resistant audit archival.")
    try:
        import boto3
        s3=boto3.client("s3",region_name=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION"))
        lock=s3.get_object_lock_configuration(Bucket=audit_bucket).get("ObjectLockConfiguration",{})
        versioning=s3.get_bucket_versioning(Bucket=audit_bucket).get("Status")
        if lock.get("ObjectLockEnabled")!="Enabled" or versioning!="Enabled":
            raise RuntimeError("Audit WORM bucket must have Object Lock and versioning enabled.")
        backup_bucket=os.getenv("BACKUP_S3_BUCKET", "").strip()
        if not backup_bucket:
            raise RuntimeError("Production requires BACKUP_S3_BUCKET for off-site encrypted backups.")
        backup_lock=s3.get_object_lock_configuration(Bucket=backup_bucket).get("ObjectLockConfiguration",{})
        backup_version=s3.get_bucket_versioning(Bucket=backup_bucket).get("Status")
        if backup_lock.get("ObjectLockEnabled")!="Enabled" or backup_version!="Enabled":
            raise RuntimeError("Backup bucket must have Object Lock and versioning enabled.")
    except Exception as exc:
        raise RuntimeError("Production requires a reachable S3 Object Lock audit archive bucket.") from exc


def _body()->dict[str,Any]:
    value=request.get_json(silent=True)
    return value if isinstance(value,dict) else {}


def _ensure_session(session_id:str|None,title:str="DocuSense Conversation",role:str="Engineer")->str:
    user=current_user()
    candidate=str(session_id or "").strip()
    if candidate:
        existing=database.get_session(candidate,user["tenant_id"],user["id"])
        if existing:return candidate
        # Do not silently create or overwrite a caller-supplied ID belonging to another account.
        with database.connection() as conn:
            exists=conn.execute("SELECT 1 FROM sessions WHERE id=?",(candidate,)).fetchone()
        if exists:raise PermissionError("This conversation does not belong to your account.")
    value=str(uuid.uuid4())
    database.create_session(value,str(title or "DocuSense Conversation")[:120],str(role or "Researcher")[:60],user["tenant_id"],user["id"])
    return value


def _source_labels(source_details:list[dict[str,Any]])->list[str]:
    return [f"{x['source']} - Page {x['page']}" for x in source_details]


def _store_interaction(session_id:str,query_text:str,answer:str,sources:list[dict[str,Any]],latency_ms:float,domain:str)->None:
    user=current_user()
    database.save_message(session_id,"user",query_text,[],None)
    database.save_message(session_id,"assistant",answer,sources,None)
    database.log_query_interaction(session_id,query_text,answer,latency_ms,sources,domain,user["tenant_id"],user["id"])


def _allowed_domain(user:dict[str,Any],domain:str)->bool:
    if user["role"] in {"admin","auditor"}:return True
    if user["role"]=="finance_analyst":return domain in {"finance","general","auto",None,""}
    if user["role"]=="clinician":return domain in {"healthcare","general","auto",None,""}
    return False


def _scan_with_clamav(path:Path)->None:
    required=os.getenv("REQUIRE_MALWARE_SCAN","false").lower() in {"1","true","yes"}
    enabled=os.getenv("ENABLE_CLAMAV","false").lower() in {"1","true","yes"} or required
    if not enabled:return
    clamd_host=os.getenv("CLAMD_HOST", "").strip()
    if clamd_host:
        try:
            import pyclamd
            scanner=pyclamd.ClamdNetworkSocket(host=clamd_host,port=int(os.getenv("CLAMD_PORT","3310")),timeout=60)
            result=scanner.scan_file(str(path))
        except Exception as exc:
            raise RuntimeError("Malware scan could not be completed; upload blocked.") from exc
        if result:
            status=next(iter(result.values()))[0]
            if status == "FOUND": raise ValueError("The uploaded file was flagged by malware scanning.")
            if status != "OK": raise RuntimeError("Malware scanner returned an unknown result; upload blocked.")
        return
    scanner=shutil.which("clamdscan")
    if not scanner:
        if required:raise RuntimeError("Malware scanning is required but clamdscan is not installed or CLAMD_HOST is not configured.")
        app.logger.warning("ClamAV requested but scanner not found; upload rejected")
        raise RuntimeError("Malware scanner unavailable; file upload blocked.")
    result=subprocess.run([scanner,"--no-summary",str(path)],capture_output=True,text=True,timeout=60)
    if result.returncode==1:raise ValueError("The uploaded file was flagged by malware scanning.")
    if result.returncode!=0:raise RuntimeError("Malware scan could not be completed; upload blocked.")


def _upload_metadata()->tuple[str,str,str,str]:
    user=current_user()
    domain=classify_domain("",request.form.get("domain","general"))
    if not _allowed_domain(user,domain):raise ValueError("Your account role cannot upload documents for this domain.")
    document_type=(request.form.get("document_type") or "other").strip().lower()[:60]
    version=(request.form.get("version") or "unspecified").strip()[:60]
    access_level=(request.form.get("access_level") or "Tenant").strip().title()
    if access_level not in {"Tenant","Private"}:raise ValueError("access_level must be Tenant or Private.")
    return domain,document_type,version,access_level


def _ingest_one_pdf(uploaded,*,domain:str,document_type:str,version:str,access_level:str)->tuple[dict[str,Any],int]:
    user=current_user()
    def record_outcome(status: str, size: int = 0, pages_count: int = 0, chunks_count: int = 0) -> None:
        try:
            database.log_ingestion_event(tenant_id=user["tenant_id"], user_id=user["id"], domain=domain, status=status,
                file_size_bytes=size, page_count=pages_count, chunk_count=chunks_count)
        except Exception:
            # Analytics must not leak document content or make ingestion fail if tracking is temporarily unavailable.
            app.logger.warning("Could not record a document-ingestion outcome.")
    original=(uploaded.filename or "").strip()
    if not original:
        record_outcome("failed")
        return {"status":"error","filename":"(unnamed file)","error":"Empty filename."},400
    filename=secure_filename(original)
    if not filename or not filename.lower().endswith(".pdf"):
        record_outcome("failed")
        return {"status":"error","filename":original,"error":"Only PDF files with a valid filename are supported."},415
    UPLOAD_DIR.mkdir(parents=True,exist_ok=True)
    try:os.chmod(UPLOAD_DIR,0o700)
    except OSError:pass
    doc_id=str(uuid.uuid4())
    temp_path=UPLOAD_DIR/f".{doc_id}.upload.tmp.pdf"
    encrypted_path=UPLOAD_DIR/f"{doc_id}_{filename}.enc"
    plain_legacy_path=UPLOAD_DIR/f"{doc_id}_{filename}"
    stored_path=encrypted_path if os.getenv("FILE_ENCRYPTION_KEY","").strip() else plain_legacy_path
    started=time.perf_counter()
    timings_ms={}
    try:
        uploaded.save(temp_path)
        try:os.chmod(temp_path,0o600)
        except OSError:pass
        size=temp_path.stat().st_size
        if size<=0:raise ValueError("The uploaded file is empty.")
        if size>MAX_UPLOAD_BYTES:raise RequestEntityTooLarge()
        with temp_path.open("rb") as fh:signature=fh.read(8)
        if not signature.startswith(b"%PDF-"):raise ValueError("The file does not contain a valid PDF signature.")
        _scan_with_clamav(temp_path)
        # Reject oversized page trees before OCR or full-page extraction work begins.
        import fitz
        with fitz.open(temp_path) as pdf_probe:
            if pdf_probe.is_encrypted:raise ValueError("This PDF is password-protected and cannot be indexed.")
            if pdf_probe.page_count>MAX_PDF_PAGES:raise ValueError(f"PDF exceeds the page limit of {MAX_PDF_PAGES} pages.")
        file_hash=sha256_file(temp_path)
        duplicate=database.get_document_by_hash(file_hash,user["tenant_id"])
        if duplicate and database.get_document_scoped(duplicate["id"],user["id"],user["tenant_id"],user["role"]):
            record_outcome("duplicate", size=size)
            temp_path.unlink(missing_ok=True)
            return {"status":"already_indexed","message":"This PDF is already present in your accessible document collection."},200
        used_bytes=database.get_tenant_storage_bytes(user["tenant_id"])
        if used_bytes+size>MAX_TENANT_STORAGE_BYTES:
            raise ValueError("Your organisation has reached its configured document storage quota. Contact an administrator.")
        extraction_start=time.perf_counter()
        pages=extract_pdf_pages(temp_path,use_ocr=os.getenv("ENABLE_OCR","true").lower() in {"1","true","yes","on"})
        timings_ms["extract_including_ocr_ms"]=round((time.perf_counter()-extraction_start)*1000,2)
        if len(pages)>MAX_PDF_PAGES:raise ValueError(f"PDF exceeds the page limit of {MAX_PDF_PAGES} pages.")
        chunk_start=time.perf_counter()
        chunks=recursive_chunk_text(pages,chunk_size=250,chunk_overlap=50)
        timings_ms["chunk_ms"]=round((time.perf_counter()-chunk_start)*1000,2)
        if not chunks:raise ValueError("No usable text chunks were created from this PDF.")
        encrypted=encrypt_file(temp_path,stored_path)
        index_start=time.perf_counter()
        added=index_document_chunks(filename,chunks,document_id=doc_id,domain=domain,document_type=document_type,
            version=version,access_level=access_level,tenant_id=user["tenant_id"],owner_user_id=user["id"])
        timings_ms["embedding_and_vector_upsert_ms"]=round((time.perf_counter()-index_start)*1000,2)
        full_text="\n\n".join(p.get("text","") for p in pages)
        summary_start=time.perf_counter()
        try:summary=summarize_text(full_text)
        except Exception as exc:
            app.logger.warning("Summary generation failed for document %s: %s",doc_id,exc);summary=None
        timings_ms["summary_attempt_ms"]=round((time.perf_counter()-summary_start)*1000,2)
        database.save_document_record(doc_id=doc_id,filename=filename,file_path=str(stored_path),file_hash=file_hash,
            file_size_bytes=size,page_count=len(pages),chunk_count=added,domain=domain,document_type=document_type,
            version=version,access_level=access_level,owner_user_id=user["id"],tenant_id=user["tenant_id"])
        if summary:
            summary_key=filename if version=="unspecified" else f"{filename} ({version})"
            database.save_summary(summary_key,summary,doc_id=doc_id,tenant_id=user["tenant_id"])
        timings_ms["total_before_audit_ms"]=round((time.perf_counter()-started)*1000,2)
        audit("document.uploaded","document",doc_id,{"domain":domain,"bytes":size,"pages":len(pages),"encrypted_at_rest":encrypted,"timings_ms":timings_ms})
        record_outcome("indexed", size=size, pages_count=len(pages), chunks_count=added)
        return {"status":"success","document_id":doc_id,"filename":filename,"domain":domain,"document_type":document_type,
                "version":version,"pages_total":len(pages),"pages_extracted":sum(1 for p in pages if p.get("text")),
                "unreadable_pages":sum(1 for p in pages if not p.get("text")),"chunks_added":added,
                "summary_status":"generated" if summary else "not_generated","file_size_bytes":size,
                "encrypted_at_rest":encrypted,"timings_ms":timings_ms},201
    except RequestEntityTooLarge:
        record_outcome("failed", size=(temp_path.stat().st_size if temp_path.exists() else 0))
        return {"status":"error","filename":filename,"error":f"File exceeds the {MAX_UPLOAD_MB} MB per-file limit."},413
    except Exception as exc:
        record_outcome("failed", size=(temp_path.stat().st_size if temp_path.exists() else 0))
        app.logger.exception("PDF ingestion failed for document %s",doc_id)
        try:delete_document_vectors(doc_id,filename)
        except Exception:app.logger.exception("Could not roll back vector index for document %s",doc_id)
        try:database.delete_document_record_scoped(doc_id,user["tenant_id"])
        except Exception:app.logger.exception("Could not roll back metadata for document %s",doc_id)
        temp_path.unlink(missing_ok=True);stored_path.unlink(missing_ok=True);plain_legacy_path.unlink(missing_ok=True)
        return {"status":"error","filename":filename,"error":str(exc)},400
    finally:
        temp_path.unlink(missing_ok=True)


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error":f"Upload request exceeds the combined limit of {MAX_BATCH_UPLOAD_MB} MB."}),413

def _collect_infrastructure_health():
    production=os.getenv("APP_ENV","development").lower() in {"prod","production"}
    infra=infrastructure_health()
    try:
        with database.connection() as conn: conn.execute("SELECT 1").fetchone()
        infra["database"]="ok"
    except Exception:
        infra["database"]="unavailable"
    if os.getenv("ENABLE_CLAMAV","false").lower() in {"1","true","yes"} or os.getenv("REQUIRE_MALWARE_SCAN","false").lower() in {"1","true","yes"}:
        try:
            import pyclamd
            scanner=pyclamd.ClamdNetworkSocket(host=os.getenv("CLAMD_HOST","localhost"),port=int(os.getenv("CLAMD_PORT","3310")),timeout=3)
            infra["malware_scanner"]="ok" if scanner.ping() else "unavailable"
        except Exception:
            infra["malware_scanner"]="unavailable"
    else:
        infra["malware_scanner"]="not_configured"
    try:
        from rag_engine import get_collection
        get_collection().count()
        infra["vector_store"]="ok"
    except Exception:
        infra["vector_store"]="unavailable"
    infra["kms"]="ok" if all(os.getenv(k,"").strip() for k in ("DATA_ENCRYPTION_KEY","FILE_ENCRYPTION_KEY","IDENTIFIER_HASH_KEY")) else "not_configured"
    required={"database":"ok","vector_store":"ok"}
    if production:
        required.update({"redis":"ok","malware_scanner":"ok","kms":"ok"})
    healthy=all(infra.get(k)==v for k,v in required.items())
    return healthy, infra

@app.route("/health")
def health():
    # Liveness only: avoid disclosing infrastructure topology to anonymous callers.
    return jsonify({"status":"alive","service":"DocuSense AI"}), 200

@app.route("/ready")
def ready():
    healthy, _infra = _collect_infrastructure_health()
    return jsonify({"status":"ready" if healthy else "not_ready"}), (200 if healthy else 503)

@app.route("/api/admin/ops/health")
@roles_required("admin")
def admin_infrastructure_health():
    healthy, infra = _collect_infrastructure_health()
    return jsonify({"status":"ready" if healthy else "degraded", "infrastructure":infra}), (200 if healthy else 503)

@app.route("/internal/metrics")
def internal_metrics():
    """Minimal Prometheus text endpoint; protected by a machine-only bearer token."""
    expected=os.getenv("METRICS_BEARER_TOKEN","").strip()
    supplied=request.headers.get("Authorization","")
    if not expected or not supplied.startswith("Bearer ") or not hmac.compare_digest(supplied[7:],expected):
        # Avoid advertising the endpoint or whether a token is configured.
        return Response("Not found\n",status=404,mimetype="text/plain")
    try:
        with database.connection() as conn:
            documents=int(conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0] or 0)
            queries_24h=int(conn.execute("SELECT COUNT(*) FROM query_logs WHERE created_at >= datetime('now','-1 days')").fetchone()[0] or 0)
            failed_uploads_24h=int(conn.execute("SELECT COUNT(*) FROM ingestion_events WHERE status='failed' AND created_at >= datetime('now','-1 days')").fetchone()[0] or 0)
            latency=conn.execute("SELECT AVG(latency_ms) FROM query_logs WHERE created_at >= datetime('now','-1 days')").fetchone()[0]
        lines=[
            "# HELP docusense_documents_total Documents currently indexed.",
            "# TYPE docusense_documents_total gauge",
            f"docusense_documents_total {documents}",
            "# HELP docusense_queries_24h_total Queries processed in the last 24 hours.",
            "# TYPE docusense_queries_24h_total gauge",
            f"docusense_queries_24h_total {queries_24h}",
            "# HELP docusense_failed_uploads_24h_total Failed upload attempts in the last 24 hours.",
            "# TYPE docusense_failed_uploads_24h_total gauge",
            f"docusense_failed_uploads_24h_total {failed_uploads_24h}",
            "# HELP docusense_query_latency_ms_24h Average query latency in milliseconds over the last 24 hours.",
            "# TYPE docusense_query_latency_ms_24h gauge",
            f"docusense_query_latency_ms_24h {max(0.0,float(latency or 0)):.3f}",
        ]
        response=Response("\n".join(lines)+"\n",mimetype="text/plain; version=0.0.4; charset=utf-8")
        response.headers["Cache-Control"]="no-store"
        return response
    except Exception:
        app.logger.exception("Internal metrics collection failed.")
        return Response("Metrics unavailable\n",status=503,mimetype="text/plain")

@app.route("/login")
def login_page():
    return render_template("login.html",csrf_token=session.get("csrf_token",""),csp_nonce=getattr(g,"csp_nonce",""),sso_enabled=OIDC_ENABLED)

@app.route("/reset-password")
def password_reset_page():
    return render_template("reset_password.html",csrf_token=session.get("csrf_token",""),csp_nonce=getattr(g,"csp_nonce",""))


def _send_password_reset_email(user:dict[str,Any], token:str)->None:
    host=os.getenv("SMTP_HOST","").strip()
    sender=os.getenv("SMTP_FROM","").strip()
    base=os.getenv("PUBLIC_BASE_URL","").strip().rstrip("/")
    if not host or not sender or not base:
        raise RuntimeError("Password reset email is not configured. Set SMTP_HOST, SMTP_FROM and PUBLIC_BASE_URL.")
    link=f"{base}/reset-password?token={quote(token)}"
    msg=EmailMessage()
    msg["Subject"]="Reset your DocuSense AI password"
    msg["From"]=sender
    msg["To"]=user["email"]
    msg.set_content(f"A password reset was requested for your DocuSense AI account.\n\nUse this single-use link within 20 minutes:\n{link}\n\nIf you did not request this, ignore this message. Do not share the link.")
    port=int(os.getenv("SMTP_PORT","587"))
    timeout=int(os.getenv("SMTP_TIMEOUT_SECONDS","15"))
    if os.getenv("SMTP_USE_SSL","false").lower() in {"1","true","yes"}:
        with smtplib.SMTP_SSL(host,port,timeout=timeout) as server:
            if os.getenv("SMTP_USERNAME"):server.login(os.getenv("SMTP_USERNAME"),os.getenv("SMTP_PASSWORD",""))
            server.send_message(msg)
    else:
        with smtplib.SMTP(host,port,timeout=timeout) as server:
            server.ehlo();server.starttls();server.ehlo()
            if os.getenv("SMTP_USERNAME"):server.login(os.getenv("SMTP_USERNAME"),os.getenv("SMTP_PASSWORD",""))
            server.send_message(msg)


@app.route("/api/auth/password/reset/request",methods=["POST"])
def auth_password_reset_request():
    data=_body();email=str(data.get("email") or "").strip().lower()
    # Identical response for unknown and known accounts prevents account enumeration.
    generic={"status":"accepted","message":"If an active account matches that email, password reset instructions will be sent."}
    if not email or len(email)>254:return jsonify(generic),202
    user=database.get_user_by_email(email)
    if user and user.get("is_active"):
        token=__import__("secrets").token_urlsafe(36)
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest()
        try:
            database.create_password_reset_token(token_hash,user["id"],user["tenant_id"],int(time.time())+1200)
            _send_password_reset_email(user,token)
            database.audit_event(tenant_id=user["tenant_id"],user_id=user["id"],action="auth.password_reset_requested")
        except Exception:
            database.delete_password_reset_token(token_hash)
            app.logger.exception("Password reset notification could not be delivered")
    return jsonify(generic),202


@app.route("/api/auth/password/reset/confirm",methods=["POST"])
def auth_password_reset_confirm():
    data=_body();token=str(data.get("token") or "").strip();password=str(data.get("new_password") or "")
    if len(token)<30 or len(token)>200:return jsonify({"error":"The reset link is invalid or expired."}),400
    try:
        reset_identity=database.consume_password_reset_token(hashlib.sha256(token.encode("utf-8")).hexdigest(),password)
    except ValueError as exc:return jsonify({"error":str(exc)}),400
    if not reset_identity:return jsonify({"error":"The reset link is invalid, expired or already used."}),400
    database.audit_event(tenant_id=reset_identity["tenant_id"],user_id=reset_identity["user_id"],action="auth.password_reset_completed")
    return jsonify({"status":"success","message":"Password updated. Sign in again using your new password."})


@app.route("/auth/sso/login")
def auth_sso_login():
    if not OIDC_ENABLED or oidc_client is None:return jsonify({"error":"Enterprise single sign-on is not configured."}),404
    redirect_uri=url_for("auth_sso_callback",_external=True)
    return oidc_client.authorize_redirect(redirect_uri,code_challenge_method="S256")


@app.route("/auth/sso/callback")
def auth_sso_callback():
    if not OIDC_ENABLED or oidc_client is None:return jsonify({"error":"Enterprise single sign-on is not configured."}),404
    try:
        token=oidc_client.authorize_access_token()
        claims=token.get("userinfo") or oidc_client.userinfo()
        email=str(claims.get("email") or "").strip().lower()
        if not email or not claims.get("email_verified"):
            return redirect(url_for("login_page"))
        user=database.get_user_by_email(email)
        # SSO identities must be pre-provisioned and linked by a verified email; no just-in-time account creation.
        if not user or not user.get("is_active"):
            app.logger.warning("OIDC sign-in rejected: no active pre-provisioned local identity")
            return redirect(url_for("login_page"))
        if os.getenv("REQUIRE_MFA","false").lower() in {"1","true","yes"}:
            amr=claims.get("amr") or token.get("amr") or []
            if isinstance(amr,str):amr=[amr]
            required_amr={x.strip().lower() for x in os.getenv("OIDC_MFA_AMR_VALUES","mfa,otp,hwk").split(",") if x.strip()}
            if not required_amr.intersection({str(x).lower() for x in amr}):
                app.logger.warning("OIDC sign-in rejected: identity provider did not assert an accepted MFA method")
                return redirect(url_for("login_page"))
        _complete_login(user)
        return redirect(url_for("index"))
    except Exception:
        app.logger.exception("Enterprise OIDC callback failed")
        return redirect(url_for("login_page"))

@app.route("/")
def index():
    user=current_user()
    if not user:return redirect(url_for("login_page"))
    voice_default = False
    voice_enabled = os.getenv("ENABLE_BROWSER_VOICE",str(voice_default).lower()).lower() in {"1","true","yes","on"}
    return render_template("index.html",csrf_token=session.get("csrf_token",""),current_user=user,
                           voice_enabled=voice_enabled,csp_nonce=getattr(g,"csp_nonce",""))

def _issue_mfa_recovery_codes(user: dict[str, Any]) -> list[str]:
    import secrets
    codes=[secrets.token_hex(8).upper() for _ in range(10)]
    database.replace_mfa_recovery_codes(user["id"],user["tenant_id"],codes)
    database.audit_event(tenant_id=user["tenant_id"],user_id=user["id"],action="security.mfa_recovery_codes_generated",
                         resource_type="user",resource_id=user["id"],details={"code_count":len(codes)})
    return codes


def _complete_login(user:dict[str,Any])->dict[str,Any]:
    import secrets
    session.clear();session.permanent=True
    now=int(time.time());absolute_expiry=now+int(os.getenv("MAX_SESSION_HOURS","8"))*3600
    expiry=min(now+int(os.getenv("SESSION_LIFETIME_MINUTES","30"))*60,absolute_expiry)
    token=secrets.token_urlsafe(48);csrf=secrets.token_urlsafe(32)
    database.create_auth_session(token,csrf,user["id"],user["tenant_id"],expiry)
    session["user_id"]=user["id"];session["auth_session_id"]=token;session["expires_at"]=expiry
    session["absolute_expires_at"]=absolute_expiry
    session["csrf_token"]=csrf
    database.update_last_login(user["id"])
    database.audit_event(tenant_id=user["tenant_id"],user_id=user["id"],action="auth.login_success",ip_address=request.remote_addr,user_agent=request.headers.get("User-Agent",""))
    return {"status":"success","csrf_token":session["csrf_token"],"user":{"id":user["id"],"email":user["email"],"role":user["role"]}}

@app.route("/api/auth/login",methods=["POST"])
def auth_login():
    if os.getenv("SSO_ONLY","false").lower() in {"1","true","yes"}:
        return jsonify({"error":"Password sign-in is disabled. Use your organisation's single sign-on."}),403
    data=_body();email=str(data.get("email") or "").strip().lower();password=str(data.get("password") or "")
    ip=request.remote_addr or "unknown"
    if not email or not password:return jsonify({"error":"Email and password are required."}),400
    if database.auth_is_locked(email,ip):return jsonify({"error":"Account temporarily locked after repeated failed sign-in attempts. Try again in 15 minutes."}),429
    user=database.get_user_by_email(email)
    if not user or not user.get("is_active") or not database.verify_user_password(user,password):
        database.record_auth_failure(email,ip)
        audit("auth.login_failed", "user", None, {"email_hash":__import__("hashlib").sha256(email.encode()).hexdigest()})
        return jsonify({"error":"Invalid email or password."}),401
    database.clear_auth_failures(email,ip)
    if os.getenv("REQUIRE_MFA","false").lower() in {"1","true","yes"} and not user.get("mfa_enabled"):
        session.clear();session["pending_mfa_enroll_user_id"]=user["id"];session["csrf_token"]=__import__("secrets").token_urlsafe(32)
        return jsonify({"mfa_enrollment_required":True,"csrf_token":session["csrf_token"],"message":"Multi-factor authentication setup is required."})
    if user.get("mfa_enabled"):
        session.clear();session["pending_mfa_user_id"]=user["id"];session["csrf_token"]=__import__("secrets").token_urlsafe(32)
        return jsonify({"mfa_required":True,"csrf_token":session["csrf_token"],"message":"Enter the current code from your authenticator app."})
    return jsonify(_complete_login(user))

@app.route("/api/auth/me")
def auth_me():
    user=current_user()
    return jsonify({"authenticated":bool(user),"user":({"id":user["id"],"email":user["email"],"role":user["role"]} if user else None),"csrf_token":session.get("csrf_token")})

@app.route("/api/auth/mfa/verify",methods=["POST"])
def auth_mfa_verify():
    user_id=session.get("pending_mfa_user_id")
    if not user_id:return jsonify({"error":"No MFA sign-in challenge is active."}),400
    user=database.get_user(user_id);code=str(_body().get("code") or "").strip()
    if not user or not user.get("mfa_enabled") or not user.get("mfa_secret"):
        session.clear();return jsonify({"error":"MFA challenge is invalid. Sign in again."}),401
    try:
        import pyotp
        valid=bool(pyotp.TOTP(user["mfa_secret"]).verify(code,valid_window=1))
    except Exception:valid=False
    used_recovery=False
    if not valid:
        used_recovery=database.consume_mfa_recovery_code(user["id"],user["tenant_id"],code)
        valid=used_recovery
    if not valid:return jsonify({"error":"The authenticator or recovery code is invalid, expired or already used."}),401
    result=_complete_login(user)
    if used_recovery:
        database.audit_event(tenant_id=user["tenant_id"],user_id=user["id"],action="security.mfa_recovery_code_used",resource_type="user",resource_id=user["id"],details={"remaining_codes":database.count_mfa_recovery_codes(user["id"],user["tenant_id"])})
        result["recovery_code_used"]=True
        result["recovery_codes_remaining"]=database.count_mfa_recovery_codes(user["id"],user["tenant_id"])
    return jsonify(result)

@app.route("/api/auth/mfa/enroll-setup",methods=["POST"])
def auth_mfa_enroll_setup():
    user_id=session.get("pending_mfa_enroll_user_id")
    if not user_id:return jsonify({"error":"No MFA enrollment is pending."}),400
    user=database.get_user(user_id)
    if not user:return jsonify({"error":"Account not found."}),404
    import pyotp
    secret=pyotp.random_base32();database.set_user_mfa_secret(user_id,secret)
    uri=pyotp.TOTP(secret).provisioning_uri(name=user["email"],issuer_name="DocuSense AI")
    session["mfa_enroll_secret_ready"]=True
    return jsonify({"secret":secret,"provisioning_uri":uri,"message":"Add this account to your authenticator app, then confirm with a current code."})

@app.route("/api/auth/mfa/enroll-confirm",methods=["POST"])
def auth_mfa_enroll_confirm():
    user_id=session.get("pending_mfa_enroll_user_id")
    if not user_id or not session.get("mfa_enroll_secret_ready"):return jsonify({"error":"Start MFA enrollment first."}),400
    user=database.get_user(user_id);code=str(_body().get("code") or "").strip()
    if not user or not user.get("mfa_secret"):return jsonify({"error":"MFA setup could not be loaded."}),400
    import pyotp
    if not pyotp.TOTP(user["mfa_secret"]).verify(code,valid_window=1):return jsonify({"error":"The authentication code is invalid or expired."}),401
    database.enable_user_mfa(user_id);user=database.get_user(user_id)
    codes=_issue_mfa_recovery_codes(user)
    result=_complete_login(user);result["recovery_codes"]=codes
    return jsonify(result)

@app.route("/api/auth/mfa/setup",methods=["POST"])
def auth_mfa_setup():
    user=current_user()
    import pyotp
    secret=pyotp.random_base32();database.set_user_mfa_secret(user["id"],secret)
    uri=pyotp.TOTP(secret).provisioning_uri(name=user["email"],issuer_name="DocuSense AI")
    audit("security.mfa_setup_started","user",user["id"])
    return jsonify({"secret":secret,"provisioning_uri":uri,"message":"Scan or manually enter the secret in your authenticator app, then confirm the code."})

@app.route("/api/auth/mfa/confirm",methods=["POST"])
def auth_mfa_confirm():
    user=current_user();code=str(_body().get("code") or "").strip();record=database.get_user(user["id"])
    import pyotp
    if not record or not record.get("mfa_secret") or not pyotp.TOTP(record["mfa_secret"]).verify(code,valid_window=1):
        return jsonify({"error":"The authentication code is invalid or expired."}),401
    database.enable_user_mfa(user["id"]);audit("security.mfa_enabled","user",user["id"])
    codes=_issue_mfa_recovery_codes(user)
    return jsonify({"status":"enabled","recovery_codes":codes})

@app.route("/api/auth/mfa/recovery-codes",methods=["POST"])
def auth_mfa_recovery_codes():
    user=current_user();record=database.get_user(user["id"]);code=str(_body().get("code") or "").strip()
    if not record or not record.get("mfa_enabled") or not record.get("mfa_secret"):
        return jsonify({"error":"MFA must be enabled before generating recovery codes."}),400
    try:
        import pyotp
        valid=bool(pyotp.TOTP(record["mfa_secret"]).verify(code,valid_window=1))
    except Exception:valid=False
    if not valid:return jsonify({"error":"Enter a current authenticator code to rotate recovery codes."}),401
    codes=_issue_mfa_recovery_codes(record)
    return jsonify({"status":"generated","recovery_codes":codes,"message":"Previous recovery codes have been invalidated. Save these new codes now."})


@app.route("/api/auth/password/change",methods=["POST"])
def auth_change_password():
    user=current_user();data=_body()
    current=str(data.get("current_password") or "")
    new=str(data.get("new_password") or "")
    if not current or not new:return jsonify({"error":"Current and new passwords are required."}),400
    record=database.get_user(user["id"])
    if not record or not database.verify_user_password(record,current):
        audit("auth.password_change_failed","user",user["id"],{"reason":"current_password_mismatch"})
        return jsonify({"error":"Current password is incorrect."}),401
    try:database.validate_password_strength(new)
    except ValueError as exc:return jsonify({"error":str(exc)}),400
    if database.verify_user_password(record,new):return jsonify({"error":"Choose a password different from your current password."}),400
    database.update_user_password(user["id"],new)
    audit("auth.password_changed","user",user["id"])
    database.revoke_user_auth_sessions(user["id"],user["tenant_id"])
    session.clear()
    return jsonify({"status":"password_changed","message":"Password changed. All active sessions were revoked; sign in again."})

@app.route("/api/auth/logout",methods=["POST"])
def auth_logout():
    audit("auth.logout")
    database.revoke_auth_session(session.get("auth_session_id"))
    session.clear()
    return jsonify({"status":"signed_out"})

@app.route("/api/admin/users",methods=["GET","POST"])
@roles_required("admin")
def admin_users():
    user=current_user()
    if request.method=="GET":return jsonify({"users":database.list_users(user["tenant_id"])})
    data=_body();email=str(data.get("email") or "").strip().lower();password=str(data.get("password") or "");role=str(data.get("role") or "")
    try:
        created=database.create_user(email,password,role,user["tenant_id"])
        audit("admin.user_created","user",created["id"],{"role":role})
        return jsonify({"user":created}),201
    except ValueError as exc:return jsonify({"error":str(exc)}),400
    except Exception:return jsonify({"error":"Could not create account. The email may already exist."}),409

@app.route("/api/admin/users/<user_id>/status",methods=["PATCH"])
@roles_required("admin")
def admin_user_status(user_id:str):
    actor=current_user();status_value=_body().get("is_active")
    if not isinstance(status_value,bool):return jsonify({"error":"is_active must be a JSON boolean."}),400
    active=status_value
    if user_id==actor["id"] and not active:return jsonify({"error":"You cannot deactivate your own active admin account."}),400
    if not database.set_user_active(user_id,actor["tenant_id"],active):return jsonify({"error":"User not found in this organisation."}),404
    revoked=database.revoke_user_auth_sessions(user_id,actor["tenant_id"]) if not active else 0
    audit("admin.user_status_changed","user",user_id,{"is_active":active,"revoked_sessions":revoked})
    return jsonify({"status":"updated","revoked_sessions":revoked})

@app.route("/api/admin/users/<user_id>/revoke-sessions",methods=["POST"])
@roles_required("admin")
def admin_revoke_user_sessions(user_id:str):
    actor=current_user()
    target=database.get_user(user_id)
    if not target or target["tenant_id"]!=actor["tenant_id"]:
        return jsonify({"error":"User not found in this organisation."}),404
    count=database.revoke_user_auth_sessions(user_id,actor["tenant_id"])
    audit("admin.user_sessions_revoked","user",user_id,{"revoked_count":count})
    return jsonify({"status":"revoked","revoked_count":count})



@app.route("/api/admin/users/<user_id>/mfa-reset",methods=["POST"])
@roles_required("admin")
def admin_reset_user_mfa(user_id:str):
    actor=current_user()
    target=database.get_user(user_id)
    if not target or target["tenant_id"]!=actor["tenant_id"]:
        return jsonify({"error":"User not found in this organisation."}),404
    if not database.reset_user_mfa(user_id,actor["tenant_id"]):
        return jsonify({"error":"Could not reset MFA for this user."}),400
    revoked=database.revoke_user_auth_sessions(user_id,actor["tenant_id"])
    audit("admin.user_mfa_reset","user",user_id,{"revoked_sessions":revoked})
    return jsonify({"status":"mfa_reset","revoked_sessions":revoked,"message":"MFA was reset. The user must sign in again and enroll a new authenticator."})

@app.route("/api/admin/documents/<doc_id>/acl/<user_id>",methods=["DELETE"])
@roles_required("admin")
def admin_revoke_document_acl(doc_id:str,user_id:str):
    actor=current_user()
    doc=database.get_document_scoped(doc_id,actor["id"],actor["tenant_id"],actor["role"])
    target=database.get_user(user_id)
    if not doc or not target or target["tenant_id"]!=actor["tenant_id"]:
        return jsonify({"error":"Document or user not found in this organisation."}),404
    removed=database.revoke_document_access(doc_id,target["id"])
    audit("document.access_revoked","document",doc_id,{"target_user_id":target["id"],"removed":removed})
    return jsonify({"status":"revoked","removed":removed})


@app.route("/api/admin/documents/<doc_id>/acl",methods=["POST"])
@roles_required("admin")
def admin_document_acl(doc_id:str):
    actor=current_user();doc=database.get_document_scoped(doc_id,actor["id"],actor["tenant_id"],actor["role"])
    data=_body();target=database.get_user(str(data.get("user_id") or ""));permission=str(data.get("permission") or "read")
    if not doc or not target or target["tenant_id"]!=actor["tenant_id"]:return jsonify({"error":"Document or user not found in this organisation."}),404
    if permission not in {"read","write"}:return jsonify({"error":"permission must be read or write."}),400
    database.grant_document_access(doc_id,target["id"],permission);audit("document.access_granted","document",doc_id,{"target_user_id":target["id"],"permission":permission})
    return jsonify({"status":"granted"})

@app.route("/api/audit")
@roles_required("admin","auditor")
def audit_feed():
    u=current_user();return jsonify({"events":database.list_audit_events_for_user(u["tenant_id"],200)})

@app.route("/api/metrics")
def get_metrics():
    u=current_user();metrics=database.get_dashboard_metrics(u["tenant_id"],u["id"])
    docs=database.get_documents_for_user(u["id"],u["tenant_id"],u["role"])
    metrics["total_documents"]=len(docs);metrics["total_pages"]=sum(int(d.get("page_count") or 0) for d in docs);metrics["total_chunks"]=sum(int(d.get("chunk_count") or 0) for d in docs)
    metrics["recent_documents"]=[{k:d.get(k) for k in ("filename","page_count","chunk_count","upload_timestamp","status","domain")} for d in docs[:5]]
    metrics["vector_store_documents"]=len(docs);metrics["avg_latency"]=metrics["avg_latency_ms"]
    return jsonify(metrics)

@app.route("/api/documents")
def list_documents():
    u=current_user();return jsonify({"documents":database.get_documents_for_user(u["id"],u["tenant_id"],u["role"])})

@app.route("/api/documents/<doc_id>",methods=["DELETE"])
def remove_document(doc_id:str):
    u=current_user();record=database.get_document_scoped(doc_id,u["id"],u["tenant_id"],u["role"])
    if not record:return jsonify({"error":"Document not found."}),404
    if u["role"]=="auditor" or (u["role"]!="admin" and record.get("owner_user_id")!=u["id"]):return jsonify({"error":"You do not have permission to delete this document."}),403
    try:
        delete_document_vectors(doc_id,record["filename"])
        deleted=database.delete_document_record_scoped(doc_id,u["tenant_id"])
        if deleted:Path(deleted["file_path"]).unlink(missing_ok=True)
        audit("document.deleted","document",doc_id)
        return jsonify({"status":"deleted","document_id":doc_id})
    except Exception:
        app.logger.exception("Document deletion failed")
        return jsonify({"error":"Document deletion failed. Check the server logs."}),500

@app.route("/api/summaries")
def get_summaries():
    u=current_user();docs=database.get_documents_for_user(u["id"],u["tenant_id"],u["role"])
    summaries=database.list_summaries_for_docs([d["id"] for d in docs])
    return jsonify(summaries)

@app.route("/api/graph")
def get_graph():
    u=current_user()
    docs=database.get_documents_for_user(u["id"],u["tenant_id"],u["role"])
    accessible={str(d["id"]) for d in docs}
    return jsonify(build_knowledge_map(u["tenant_id"],accessible,limit=50))

@app.route("/api/analytics/overview")
def analytics_overview():
    u=current_user()
    days=request.args.get("days", default=30, type=int)
    return jsonify(build_analytics(u["tenant_id"],u["id"],u["role"],days=days))

@app.route("/api/analytics/audit/verify")
@roles_required("admin","auditor")
def verify_audit_chain():
    u=current_user()
    result=database.verify_audit_chain(u["tenant_id"])
    audit("audit.chain_verified","audit_chain",None,{"valid":result["valid"],"checked_events":result["checked_events"]})
    return jsonify(result)

@app.route("/api/sessions",methods=["GET","POST"])
def handle_sessions():
    u=current_user()
    if request.method=="POST":
        data=_body();sid=str(uuid.uuid4());database.create_session(sid,str(data.get("title") or "DocuSense Conversation")[:120],"Researcher",u["tenant_id"],u["id"])
        audit("conversation.created","session",sid);return jsonify({"status":"success","session_id":sid})
    return jsonify(database.list_sessions(u["tenant_id"],u["id"]))

@app.route("/api/sessions/<session_id>/messages")
def get_session_messages(session_id:str):
    u=current_user()
    if not database.get_session(session_id,u["tenant_id"],u["id"]):return jsonify({"error":"Conversation not found."}),404
    return jsonify({"session_id":session_id,"messages":database.get_messages(session_id,u["tenant_id"],u["id"])})

@app.route("/api/feedback",methods=["POST"])
def submit_feedback():
    u=current_user();data=_body();sid=str(data.get("session_id") or "").strip();content=str(data.get("message_content") or "").strip();rating=str(data.get("rating") or "").strip().lower()
    if not sid or not content or rating not in {"positive","negative","up","down","1","-1"}:return jsonify({"error":"session_id, message_content and valid rating are required."}),400
    if not database.get_session(sid,u["tenant_id"],u["id"]):return jsonify({"error":"Conversation not found."}),404
    database.save_feedback(sid,content,rating);audit("answer.feedback","session",sid,{"rating":rating});return jsonify({"status":"success"})

@app.route("/api/upload",methods=["POST"])
@roles_required("admin","finance_analyst","clinician")
def upload_file():
    uploaded=request.files.get("file")
    if uploaded is None:return jsonify({"error":"No file uploaded."}),400
    try:metadata=_upload_metadata()
    except ValueError as exc:return jsonify({"error":str(exc)}),400
    result,status=_ingest_one_pdf(uploaded,domain=metadata[0],document_type=metadata[1],version=metadata[2],access_level=metadata[3])
    return (jsonify(result),status)

@app.route("/api/upload/batch",methods=["POST"])
@roles_required("admin","finance_analyst","clinician")
def upload_files_batch():
    files=[x for x in request.files.getlist("files") if x and x.filename]
    if not files:files=[x for x in request.files.getlist("file") if x and x.filename]
    if not files:return jsonify({"error":"No PDF files were attached."}),400
    if len(files)>MAX_FILES_PER_BATCH:return jsonify({"error":f"A batch can contain at most {MAX_FILES_PER_BATCH} files.","max_files":MAX_FILES_PER_BATCH}),400
    try:metadata=_upload_metadata()
    except ValueError as exc:return jsonify({"error":str(exc)}),400
    results=[]
    for i,file in enumerate(files):
        item,_status=_ingest_one_pdf(file,domain=metadata[0],document_type=metadata[1],version=metadata[2],access_level=metadata[3]);item["index"]=i;results.append(item)
    success=sum(x.get("status")=="success" for x in results);dupes=sum(x.get("status")=="already_indexed" for x in results);failed=len(results)-success-dupes
    return jsonify({"status":"success" if failed==0 else "partial" if success+dupes else "failed","total_files":len(results),"uploaded_count":success,"already_indexed_count":dupes,"failed_count":failed,"results":results})

@app.route("/api/query",methods=["POST"])
def query_rag():
    u=current_user();data=_body();query=str(data.get("query") or "").strip()
    if not query:return jsonify({"error":"Query is empty."}),400
    if len(query)>8000:return jsonify({"error":"Query is too long (maximum 8,000 characters)."}),400
    try:
        top_k=max(1,min(int(data.get("top_k",6)),15));temperature=max(0.0,min(float(data.get("temperature",0.1)),1.0))
        domain_arg=data.get("domain")
        if domain_arg in ("", "auto",None):domain_arg=None
        elif not isinstance(domain_arg,str):return jsonify({"error":"domain must be a string."}),400
        else:domain_arg=classify_domain("",domain_arg)
        if not _allowed_domain(u,domain_arg):return jsonify({"error":"Your account role is not authorised to query this domain."}),403
        selected=data.get("selected_doc_ids") or []
        if not isinstance(selected,list) or not all(isinstance(x,str) for x in selected):return jsonify({"error":"selected_doc_ids must be a list."}),400
        accessible=database.get_accessible_document_ids(u["id"],u["tenant_id"],u["role"])
        inaccessible=set(selected)-set(accessible)
        if inaccessible:return jsonify({"error":"One or more selected documents are not accessible to this account."}),404
        if data.get("session_id") and not database.get_session(str(data["session_id"]),u["tenant_id"],u["id"]):
            return jsonify({"error":"Conversation not found or not owned by this account."}),404
        start=time.perf_counter()
        retrieval=prepare_query(query,top_k=top_k,selected_doc_ids=selected,domain=domain_arg,allowed_doc_ids=accessible)
        timings_ms=dict(retrieval.get("timings_ms",{}))
        timings_ms["retrieval_and_context_ms"]=round((time.perf_counter()-start)*1000,2)
    except (TypeError,ValueError) as exc:return jsonify({"error":str(exc)}),400
    except Exception:
        app.logger.exception("Retrieval failed");return jsonify({"error":"Retrieval failed. Please retry or contact the administrator."}),500
    try:sid=_ensure_session(data.get("session_id"))
    except PermissionError as exc:return jsonify({"error":str(exc)}),403
    contexts=retrieval["contexts"];source_details=retrieval["sources"];use_stream=data.get("stream",True) is not False
    if not contexts:
        audit("rag.query","query",None,{"domain":retrieval["domain"],"document_ids":[],"source_count":0,"no_evidence":True})
        answer="I could not find relevant evidence in documents you are authorised to access."
        elapsed=(time.perf_counter()-start)*1000;_store_interaction(sid,query,answer,[],elapsed,retrieval["domain"])
        payload={"answer":answer,"sources":[],"source_details":[],"citations":[],"documents_considered":[],"evidence_check":evidence_check(answer,[],retrieval["domain"]),"confidence":None,"confidence_note":"No calibrated correctness probability is available.","latency_ms":round(elapsed,2),"timings_ms":timings_ms,"domain":retrieval["domain"],"intent":retrieval["intent"],"session_id":sid}
        if not use_stream:return jsonify(payload)
        return Response(f"data: {json.dumps({'token':answer})}\n\ndata: {json.dumps({'done':True,**payload})}\n\n",mimetype="text/event-stream",headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})
    audit("rag.query","query",None,{"domain":retrieval["domain"],"document_ids":sorted({str(x.get('document_id')) for x in source_details}),"source_count":len(source_details)})
    if not use_stream:
        try:
            generation_start=time.perf_counter()
            answer=generate_answer(query,contexts,retrieval["domain"],retrieval["intent"],temperature)
            timings_ms["generation_ms"]=round((time.perf_counter()-generation_start)*1000,2)
            elapsed=(time.perf_counter()-start)*1000;verification=evidence_check(answer,contexts,retrieval["domain"])
            _store_interaction(sid,query,answer,source_details,elapsed,retrieval["domain"])
            return jsonify({"answer":answer,"sources":_source_labels(source_details),"source_details":source_details,"citations":source_details,
                "documents_considered":retrieval.get("documents_considered",[]),"evidence_check":verification,"confidence":None,
                "confidence_note":"Not calibrated; no probability of correctness is claimed.","latency_ms":round(elapsed,2),"timings_ms":timings_ms,"domain":retrieval["domain"],"intent":retrieval["intent"],"session_id":sid})
        except Exception:
            app.logger.exception("Answer generation failed");return jsonify({"error":"Answer generation failed. No response was stored."}),503
    def generate_events():
        full=""
        try:
            generation_start=time.perf_counter()
            for token in stream_answer(query,contexts,retrieval["domain"],retrieval["intent"],temperature):
                if not full:timings_ms["time_to_first_token_ms"]=round((time.perf_counter()-generation_start)*1000,2)
                full+=token
                yield f"data: {json.dumps({'token':token},ensure_ascii=False)}\n\n"
            timings_ms["generation_ms"]=round((time.perf_counter()-generation_start)*1000,2)
            elapsed=(time.perf_counter()-start)*1000;verification=evidence_check(full,contexts,retrieval["domain"])
            _store_interaction(sid,query,full,source_details,elapsed,retrieval["domain"])
            payload={"done":True,"sources":_source_labels(source_details),"source_details":source_details,"citations":source_details,
                "documents_considered":retrieval.get("documents_considered",[]),"evidence_check":verification,"confidence":None,
                "confidence_note":"Not calibrated; no probability of correctness is claimed.","latency_ms":round(elapsed,2),"timings_ms":timings_ms,"domain":retrieval["domain"],"intent":retrieval["intent"],"session_id":sid}
            yield f"data: {json.dumps(payload,ensure_ascii=False)}\n\n"
        except Exception:
            app.logger.exception("Streaming answer generation failed");yield f"data: {json.dumps({'error':'Answer generation failed.','done':True})}\n\n"
    return Response(stream_with_context(generate_events()),mimetype="text/event-stream",headers={"Cache-Control":"no-cache, no-store","X-Accel-Buffering":"no","X-Content-Type-Options":"nosniff"})

@app.route("/api/source-chunk")
def get_source_chunk():
    u=current_user();chunk=(request.args.get("chunk_id") or "").strip()
    try:
        if chunk:
            evidence=get_chunk_evidence(chunk)
            if not evidence:return jsonify({"error":"Cited passage not found."}),404
            doc_id=str(evidence.get("document_id") or "")
            if not doc_id or not database.get_document_scoped(doc_id,u["id"],u["tenant_id"],u["role"]):return jsonify({"error":"You are not authorised to inspect this citation."}),404
            audit("source.viewed","document",doc_id,{"page":evidence.get("page")})
            return jsonify({**evidence,"excerpt":evidence["page_text"],"highlight":evidence["evidence_text"]})
        source=(request.args.get("source") or "").strip();page=int(request.args.get("page","0"));doc_id=(request.args.get("document_id") or "").strip()
        if page<1 or not doc_id:return jsonify({"error":"A valid document_id and page are required."}),400
        if not database.get_document_scoped(doc_id,u["id"],u["tenant_id"],u["role"]):return jsonify({"error":"You are not authorised to inspect this source."}),404
        chunks=get_page_chunks(source,page,doc_id)
        if not chunks:return jsonify({"error":"No extracted text exists for this page."}),404
        return jsonify({"source":source,"page":page,"document_id":doc_id,"excerpt":"\n\n".join(chunks),"highlight":""})
    except Exception:
        app.logger.exception("Source inspection failed");return jsonify({"error":"Could not load cited source."}),500

@app.route("/api/export/<session_id>")
def export_session(session_id:str):
    u=current_user()
    if not database.get_session(session_id,u["tenant_id"],u["id"]):return jsonify({"error":"Conversation not found."}),404
    messages=database.get_messages(session_id,u["tenant_id"],u["id"])
    if not messages:return jsonify({"error":"No messages found."}),404
    lines=["# DocuSense AI - Research Session",f"Session ID: {session_id}",""]
    for msg in messages:
        lines.extend(["## User Query" if msg["role"]=="user" else "## DocuSense AI Response",msg.get("content", ""),""])
        if msg.get("sources"):
            labels=[f"{x.get('source')} - Page {x.get('page')}" for x in msg["sources"] if isinstance(x,dict)]
            lines.extend(["**Sources:** "+", ".join(labels),""])
    audit("conversation.exported","session",session_id)
    return jsonify({"markdown":"\n".join(lines)})

if __name__=="__main__":
    database.init_db()
    production=os.getenv("APP_ENV","development").lower() in {"prod","production"}
    debug=os.getenv("FLASK_DEBUG","false").lower() in {"1","true","yes","on"}
    if production:
        raise SystemExit("Do not use Flask's development server in production. Run wsgi:app with Gunicorn behind a trusted HTTPS reverse proxy; see SECURITY.md.")
    app.run(host=os.getenv("HOST","127.0.0.1"),port=int(os.getenv("PORT","5000")),debug=debug,use_reloader=False)
