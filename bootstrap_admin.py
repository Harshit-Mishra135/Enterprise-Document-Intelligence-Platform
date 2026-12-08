"""Create the first DocuSense AI administrator and bind legacy data to its tenant."""
from __future__ import annotations
import getpass, re, uuid
from dotenv import load_dotenv
load_dotenv()
from runtime_secrets import load_runtime_secrets
load_runtime_secrets()
from kms_key_manager import load_kms_managed_keys
load_kms_managed_keys()
import database

def main():
    database.init_db()
    if database.count_users():
        raise SystemExit("Users already exist. Ask an existing administrator to create accounts.")
    email=input("Administrator email: ").strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",email):
        raise SystemExit("Enter a valid email address.")
    password=getpass.getpass("Password (minimum 12 characters): ")
    confirm=getpass.getpass("Confirm password: ")
    if password!=confirm:raise SystemExit("Passwords do not match.")
    tenant_id=str(uuid.uuid4())
    user=database.create_user(email,password,"admin",tenant_id)
    database.bind_legacy_data_to_tenant(tenant_id,user["id"])
    print("Administrator created.")
    print("Tenant ID:",tenant_id)
    print("Sign in at /login. Keep the tenant ID and encryption keys backed up securely.")

if __name__=="__main__":main()
