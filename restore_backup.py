"""Restore a Fernet-encrypted backup after explicit operator confirmation."""
from __future__ import annotations
import os, tarfile, tempfile, shutil, subprocess, argparse, sqlite3
from pathlib import Path, PurePosixPath
from dotenv import load_dotenv
load_dotenv()
from runtime_secrets import load_runtime_secrets
load_runtime_secrets()
from kms_key_manager import load_kms_managed_keys
load_kms_managed_keys()


def safe_extract(archive:tarfile.TarFile,destination:Path):
    root=destination.resolve()
    for member in archive.getmembers():
        path=(destination/member.name).resolve()
        if root not in path.parents and path!=root: raise RuntimeError("Backup contains an unsafe path; extraction aborted.")
        if member.issym() or member.islnk(): raise RuntimeError("Backup contains links; extraction aborted.")
    archive.extractall(destination,filter="data")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("backup",type=Path)
    parser.add_argument("--confirm-restore",action="store_true")
    args=parser.parse_args()
    if not args.confirm_restore:raise SystemExit("This overwrites active state. Re-run with --confirm-restore after taking a separate backup.")
    from cryptography.fernet import Fernet
    key=os.getenv("FILE_ENCRYPTION_KEY", "").strip()
    if not key:raise SystemExit("FILE_ENCRYPTION_KEY is required (or load the KMS-wrapped key).")
    raw=Fernet(key.encode("ascii")).decrypt(args.backup.read_bytes())
    base=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="docusense-restore-") as tmp:
        temp=Path(tmp); tar_path=temp/"restore.tar.gz"; tar_path.write_bytes(raw)
        extracted=temp/"extracted"; extracted.mkdir()
        with tarfile.open(tar_path,"r:gz") as tar:safe_extract(tar,extracted)
        pgdump=extracted/"database"/"postgres.dump"
        sqlite_dump=extracted/"database"/"docusense.sqlite"
        db_url=os.getenv("DATABASE_URL", "").strip()
        if pgdump.exists():
            if not db_url.startswith(("postgres://","postgresql://")):raise SystemExit("This archive contains PostgreSQL. Set DATABASE_URL before restore.")
            subprocess.run(["pg_restore","--clean","--if-exists","--no-owner","--dbname",db_url,str(pgdump)],check=True,timeout=1800)
        elif sqlite_dump.exists():
            if db_url.startswith(("postgres://","postgresql://")):raise SystemExit("This archive contains SQLite. Do not restore it into PostgreSQL; use the migration utility instead.")
            target=Path(os.getenv("DATABASE_PATH",str(base/"docusense.db"))).resolve();target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(sqlite_dump,target)
        for name,env_name in (("uploads","UPLOAD_DIR"),("chroma_db","CHROMA_DATA_PATH")):
            source=extracted/name
            if source.exists():
                target=Path(os.getenv(env_name,str(base/name))).resolve()
                if target.exists():shutil.rmtree(target)
                shutil.copytree(source,target)
    print("Restore finished. Verify DB integrity, vector count, file hashes, KMS access and authentication before enabling user traffic.")

if __name__=="__main__":main()
