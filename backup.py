"""Create an encrypted backup archive of DocuSense database and local state."""
from __future__ import annotations
import os, tarfile, tempfile, shutil, subprocess, sqlite3
from pathlib import Path
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
load_dotenv()
from runtime_secrets import load_runtime_secrets
load_runtime_secrets()
from kms_key_manager import load_kms_managed_keys
load_kms_managed_keys()


def _sqlite_snapshot(source: Path, destination: Path):
    src=sqlite3.connect(str(source)); dst=sqlite3.connect(str(destination))
    try: src.backup(dst)
    finally: dst.close(); src.close()


def main():
    from cryptography.fernet import Fernet
    key=os.getenv("FILE_ENCRYPTION_KEY", "").strip()
    if not key: raise SystemExit("FILE_ENCRYPTION_KEY is required to encrypt the backup archive.")
    base=Path(__file__).resolve().parent
    output=Path(os.getenv("BACKUP_DIR", str(base/"backups"))).resolve(); output.mkdir(parents=True,exist_ok=True)
    stamp=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    db_url=os.getenv("DATABASE_URL", "").strip()
    with tempfile.TemporaryDirectory(prefix="docusense-backup-") as tmp:
        work=Path(tmp); archive=work/"backup.tar.gz"
        with tarfile.open(archive,"w:gz") as tar:
            if db_url.startswith(("postgres://","postgresql://")):
                dump=work/"postgres.dump"
                env=os.environ.copy()
                result=subprocess.run(["pg_dump", "--format=custom", "--no-owner", "--file", str(dump), db_url],env=env,capture_output=True,text=True,timeout=900)
                if result.returncode: raise RuntimeError("pg_dump failed: "+(result.stderr[-1500:] or "unknown error"))
                tar.add(dump,arcname="database/postgres.dump")
            else:
                db_path=Path(os.getenv("DATABASE_PATH", str(base/"docusense.db"))).resolve()
                if db_path.exists():
                    snapshot=work/"sqlite.snapshot"; _sqlite_snapshot(db_path,snapshot); tar.add(snapshot,arcname="database/docusense.sqlite")
            for env_name, arc in (("UPLOAD_DIR","uploads"),("CHROMA_DATA_PATH","chroma_db")):
                path=Path(os.getenv(env_name,str(base/arc))).resolve()
                if path.exists(): tar.add(path,arcname=arc,recursive=True)
            # Include only non-secret deployment descriptors useful for restore.
            for name in ("requirements.txt","SECURITY.md"):
                path=base/name
                if path.exists(): tar.add(path,arcname="metadata/"+name)
        encrypted=Fernet(key.encode("ascii")).encrypt(archive.read_bytes())
        target=output/f"docusense-backup-{stamp}.tar.gz.fernet"
        temp=target.with_suffix(target.suffix+".tmp")
        with temp.open("wb") as f:
            f.write(encrypted); f.flush(); os.fsync(f.fileno())
        os.replace(temp,target)
        try: os.chmod(target,0o600)
        except OSError: pass
        print(f"Encrypted backup created: {target}")
        bucket=os.getenv("BACKUP_S3_BUCKET", "").strip()
        if bucket:
            import boto3, hashlib
            s3=boto3.client("s3",region_name=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION"))
            lock=s3.get_object_lock_configuration(Bucket=bucket).get("ObjectLockConfiguration",{})
            version=s3.get_bucket_versioning(Bucket=bucket).get("Status")
            if lock.get("ObjectLockEnabled")!="Enabled" or version!="Enabled":
                raise RuntimeError("Refusing backup upload: BACKUP_S3_BUCKET must have Object Lock and versioning enabled.")
            retention=max(30,int(os.getenv("BACKUP_WORM_RETENTION_DAYS","365")))
            retain_until=datetime.now(timezone.utc)+timedelta(days=retention)
            key=f"{os.getenv('BACKUP_S3_PREFIX','docusense-encrypted-backups').strip('/')}/{stamp}/{target.name}"
            payload=target.read_bytes(); digest=hashlib.sha256(payload).hexdigest()
            s3.put_object(Bucket=bucket,Key=key,Body=payload,ContentType="application/octet-stream",
                ObjectLockMode=os.getenv("BACKUP_WORM_MODE","COMPLIANCE").upper(),
                ObjectLockRetainUntilDate=retain_until,Metadata={"sha256":digest,"encryption":"fernet"},
                ServerSideEncryption="aws:kms",SSEKMSKeyId=os.getenv("S3_SSE_KMS_KEY_ID",os.getenv("KMS_KEY_ID")))
            print(f"Uploaded encrypted backup to s3://{bucket}/{key} with Object Lock retention.")
        elif os.getenv("APP_ENV","development").lower() in {"prod","production"}:
            raise RuntimeError("Production requires BACKUP_S3_BUCKET for off-site Object Lock backup copies.")
        else:
            print("No BACKUP_S3_BUCKET set; this backup remains local. Configure off-site immutable storage for production.")

if __name__ == "__main__": main()
