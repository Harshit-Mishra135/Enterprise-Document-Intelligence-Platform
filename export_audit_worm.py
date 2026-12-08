"""Export the tenant hash-chained audit ledger to S3 Object Lock (WORM).

Configure a bucket with Object Lock enabled, versioning enabled, and a retention
policy approved by the organisation. Run this job periodically via a scheduler.
"""
from __future__ import annotations
import os, json, hashlib, argparse
from datetime import datetime, timezone, timedelta
from dotenv import load_dotenv
load_dotenv()
from runtime_secrets import load_runtime_secrets
load_runtime_secrets()
from kms_key_manager import load_kms_managed_keys
load_kms_managed_keys()
import boto3, database


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--tenant-id", help="Tenant to export. Omit to export all tenants.")
    args=parser.parse_args()
    bucket=os.getenv("AUDIT_WORM_BUCKET", "").strip()
    if not bucket: raise SystemExit("AUDIT_WORM_BUCKET is required.")
    retention=max(30,int(os.getenv("AUDIT_WORM_RETENTION_DAYS","365")))
    region=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
    s3=boto3.client("s3",region_name=region)
    lock=s3.get_object_lock_configuration(Bucket=bucket).get("ObjectLockConfiguration",{})
    version=s3.get_bucket_versioning(Bucket=bucket).get("Status")
    if lock.get("ObjectLockEnabled")!="Enabled" or version!="Enabled":
        raise SystemExit("Refusing export: S3 bucket must have Object Lock enabled and versioning enabled.")
    with database.connection() as conn:
        if args.tenant_id:
            rows=conn.execute("SELECT tenant_id,sequence,prev_hash,event_hash,event_json,created_at FROM audit_chain WHERE tenant_id=? ORDER BY sequence",(args.tenant_id,)).fetchall()
        else:
            rows=conn.execute("SELECT tenant_id,sequence,prev_hash,event_hash,event_json,created_at FROM audit_chain ORDER BY tenant_id,sequence").fetchall()
    if not rows:
        print("No audit chain records to export."); return
    body=json.dumps([dict(r) for r in rows],ensure_ascii=False,separators=(",",":"),default=str).encode("utf-8")
    digest=hashlib.sha256(body).hexdigest()
    day=datetime.now(timezone.utc).strftime("%Y/%m/%d")
    key=f"{os.getenv('AUDIT_WORM_PREFIX','docusense-audit').strip('/')}/{day}/{digest}.json"
    until=datetime.now(timezone.utc)+timedelta(days=retention)
    s3.put_object(Bucket=bucket,Key=key,Body=body,ContentType="application/json",
        ObjectLockMode=os.getenv("AUDIT_WORM_MODE","COMPLIANCE").upper(),
        ObjectLockRetainUntilDate=until,Metadata={"sha256":digest,"row-count":str(len(rows))},
        ServerSideEncryption="aws:kms",SSEKMSKeyId=os.getenv("S3_SSE_KMS_KEY_ID",os.getenv("KMS_KEY_ID")))
    print(f"Exported {len(rows)} hash-chained audit events to s3://{bucket}/{key}")
    print(f"SHA-256: {digest}. Check object versioning and retention in your cloud account.")

if __name__=="__main__":main()
