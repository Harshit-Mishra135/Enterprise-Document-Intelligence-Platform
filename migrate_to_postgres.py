"""One-time migration of the DocuSense SQLite metadata DB into PostgreSQL.

Usage: set SOURCE_SQLITE_PATH and DATABASE_URL, then run this script. Always test on a copy first.
Uploaded files and the Chroma vector directory must be migrated separately with integrity checks.
"""
from __future__ import annotations
import os, sqlite3, sys, shutil, hashlib, argparse, tempfile
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()
from runtime_secrets import load_runtime_secrets
load_runtime_secrets()
from kms_key_manager import load_kms_managed_keys
load_kms_managed_keys()


_ENCRYPTED_FIELDS = {
    "messages": {"content", "sources"},
    "query_logs": {"query_text", "response_text", "sources_cited"},
    "feedback_logs": {"message_content"},
    "document_summaries": {"summary"},
    "secure_document_summaries": {"summary"},
    "audit_events": {"details_json"},
    "users": {"mfa_secret"},
}

def _sha256(path: Path) -> str:
    digest=hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda:handle.read(1024*1024),b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_uploads(source_db: Path, destination_dir: Path) -> tuple[int,int]:
    import database
    from secure_storage import encrypt_file, decrypt_file_to_temp
    source_dir=Path(os.getenv("SOURCE_UPLOAD_DIR", source_db.parent/"uploads")).resolve()
    destination_dir.mkdir(parents=True,exist_ok=True)
    src=sqlite3.connect(str(source_db)); src.row_factory=sqlite3.Row
    migrated=0; missing=0
    try:
        rows=src.execute("SELECT id,filename,file_path,file_hash FROM documents").fetchall()
        for row in rows:
            raw_path=str(row["file_path"] or "")
            candidate=Path(raw_path) if raw_path else source_dir/str(row["filename"] or "")
            if not candidate.is_file():
                fallback=source_dir/Path(str(row["filename"] or "")).name
                candidate=fallback if fallback.is_file() else candidate
            if not candidate.is_file():
                missing+=1; print(f"Missing source PDF for document {row['id']}: {raw_path or row['filename']}")
                continue
            target=destination_dir/(str(row["id"])+".pdf.enc")
            if candidate.suffix.lower()==".enc":
                shutil.copy2(candidate,target)
                with tempfile.TemporaryDirectory(prefix="docusense-verify-") as tmp:
                    plain=decrypt_file_to_temp(target,Path(tmp)/"verify.pdf")
                    actual_hash=_sha256(plain)
            else:
                actual_hash=_sha256(candidate)
                with tempfile.TemporaryDirectory(prefix="docusense-copy-") as tmp:
                    staged=Path(tmp)/"staged.pdf";shutil.copy2(candidate,staged)
                    if not os.getenv("FILE_ENCRYPTION_KEY","").strip():
                        raise RuntimeError("FILE_ENCRYPTION_KEY is required to encrypt migrated PDFs.")
                    encrypt_file(staged,target)
            expected=str(row["file_hash"] or "")
            if expected and actual_hash.lower()!=expected.lower():
                target.unlink(missing_ok=True)
                raise RuntimeError(f"SHA-256 mismatch for source PDF {row['id']}; migration stopped.")
            database.update_document_file_path(str(row["id"]),str(target))
            migrated+=1
    finally:
        src.close()
    return migrated,missing


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--copy-files",action="store_true",help="Copy and verify document PDFs into UPLOAD_DIR; encrypt plain PDFs using FILE_ENCRYPTION_KEY.")
    args=parser.parse_args()
    source=Path(os.getenv("SOURCE_SQLITE_PATH", "./docusense.db")).resolve()
    target=os.getenv("DATABASE_URL", "").strip()
    if not source.is_file(): raise SystemExit(f"SQLite source not found: {source}")
    if not target.startswith(("postgres://", "postgresql://")): raise SystemExit("DATABASE_URL must point to PostgreSQL.")
    import database
    if not database.USE_POSTGRES: raise SystemExit("PostgreSQL backend was not selected; set DATABASE_URL before starting.")
    database.init_db()
    src=sqlite3.connect(str(source)); src.row_factory=sqlite3.Row
    tables=[r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    migrated={}
    serial_tables={"messages","feedback_logs","entity_graph","query_logs","audit_events","auth_failures","rate_limit_events","audit_chain","ingestion_events"}
    for table in tables:
        rows=src.execute(f' SELECT * FROM "{table}"').fetchall()
        if not rows: migrated[table]=0; continue
        with database.connection() as dst:
            target_cols={r["column_name"] for r in dst.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?",(table,)).fetchall()}
            if not target_cols:
                print(f"Skipped {table}: no matching target table")
                continue
            columns=[c for c in rows[0].keys() if c in target_cols]
            quoted=", ".join('"'+c.replace('"','""')+'"' for c in columns)
            placeholders=", ".join("?" for _ in columns)
            query=f'INSERT INTO "{table}" ({quoted}) VALUES ({placeholders}) ON CONFLICT DO NOTHING'
            count=0
            for row in rows:
                values=[]
                for column in columns:
                    value=row[column]
                    if column in _ENCRYPTED_FIELDS.get(table,set()) and value is not None:
                        value=database._enc(str(value))
                    values.append(value)
                dst.execute(query, tuple(values))
                count += 1
            if table in serial_tables:
                dst.execute(f"SELECT setval(pg_get_serial_sequence('{table}','id'), GREATEST(COALESCE((SELECT MAX(id) FROM {table}),1),1), true)")
        migrated[table]=count
        print(f"Migrated {table}: {count} rows")
    src.close()
    if args.copy_files:
        destination=Path(os.getenv("UPLOAD_DIR", "./uploads")).resolve()
        copied,missing=_copy_uploads(source,destination)
        print(f"Uploaded source files copied and verified: {copied}; missing: {missing}")
    print("\nMigration completed. Compare row counts and verify document file hashes, Chroma indexing and login before switching traffic.")
    print("Sensitive text columns are re-encrypted with the active DATA_ENCRYPTION_KEY; preserve the exact existing keys using `kms_key_manager.py wrap-existing-keys` before switching.")
    print("Uploaded PDF files and the Chroma vector directory must be copied separately to encrypted volumes, preserving document IDs and vector metadata.")
    return migrated

if __name__ == "__main__": main()
