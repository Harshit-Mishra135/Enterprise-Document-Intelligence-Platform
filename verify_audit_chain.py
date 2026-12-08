from dotenv import load_dotenv
load_dotenv()
from runtime_secrets import load_runtime_secrets
load_runtime_secrets()
from kms_key_manager import load_kms_managed_keys
load_kms_managed_keys()
import argparse, json, database
p=argparse.ArgumentParser(description="Verify a tenant's hash-chained audit trail.")
p.add_argument("tenant_id")
a=p.parse_args()
print(json.dumps(database.verify_audit_chain(a.tenant_id),indent=2))
