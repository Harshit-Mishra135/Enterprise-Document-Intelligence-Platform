"""AWS KMS envelope-key bootstrap for DocuSense AI.

New deployments can create wrapped Fernet/HMAC secrets. Existing deployments
should use `wrap-existing-keys` so previously encrypted records remain readable.
Plaintext keys are never printed by this utility.
"""
from __future__ import annotations
import os, base64, argparse, secrets

_CONTEXT = {"application": "DocuSense-AI", "purpose": "application-encryption"}
_KEY_NAMES = {
    "database-fields": "KMS_DATA_KEY_CIPHERTEXT_B64",
    "file-storage": "KMS_FILE_KEY_CIPHERTEXT_B64",
    "identifier-hashing": "KMS_IDENTIFIER_KEY_CIPHERTEXT_B64",
}


def _client():
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError("KMS support requires boto3. Install requirements.txt.") from exc
    return boto3.client("kms", region_name=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION"))


def _unwrap(env_name: str, client) -> str:
    blob = os.getenv(env_name, "").strip()
    if not blob:
        raise RuntimeError(f"Missing {env_name}; create or import a wrapped key with kms_key_manager.py.")
    purpose = {v: k for k, v in _KEY_NAMES.items()}[env_name]
    context = {**_CONTEXT, "key-purpose": purpose}
    try:
        # Current format: KMS encrypts the exact printable Fernet/HMAC key.
        response = client.decrypt(CiphertextBlob=base64.b64decode(blob), EncryptionContext={**context, "key-format": "raw-string-v1"})
        return response["Plaintext"].decode("ascii")
    except Exception:
        # Backward compatibility with the initial prototype tool, which used
        # GenerateDataKey for all three values and base64-encoded its raw bytes.
        response = client.decrypt(CiphertextBlob=base64.b64decode(blob), EncryptionContext=context)
        return base64.urlsafe_b64encode(response["Plaintext"]).decode("ascii")


def load_kms_managed_keys() -> bool:
    key_id = os.getenv("KMS_KEY_ID", "").strip()
    if not key_id:
        if os.getenv("APP_ENV", "development").lower() in {"prod", "production"}:
            raise RuntimeError("Production requires KMS_KEY_ID and KMS-wrapped encryption keys.")
        return False
    client = _client()
    os.environ["DATA_ENCRYPTION_KEY"] = _unwrap("KMS_DATA_KEY_CIPHERTEXT_B64", client)
    os.environ["FILE_ENCRYPTION_KEY"] = _unwrap("KMS_FILE_KEY_CIPHERTEXT_B64", client)
    os.environ["IDENTIFIER_HASH_KEY"] = _unwrap("KMS_IDENTIFIER_KEY_CIPHERTEXT_B64", client)
    return True


def _encrypt_string(client, key_id: str, purpose: str, value: str) -> str:
    response = client.encrypt(
        KeyId=key_id,
        Plaintext=value.encode("ascii"),
        EncryptionContext={**_CONTEXT, "key-purpose": purpose, "key-format": "raw-string-v1"},
    )
    return base64.b64encode(response["CiphertextBlob"]).decode("ascii")


def create_wrapped_keys() -> None:
    """Generate fresh encryption keys. Use only for a new deployment."""
    from cryptography.fernet import Fernet
    key_id = os.getenv("KMS_KEY_ID", "").strip()
    if not key_id:
        raise SystemExit("Set KMS_KEY_ID and AWS_REGION before generating wrapped keys.")
    client = _client()
    values = {
        "database-fields": Fernet.generate_key().decode("ascii"),
        "file-storage": Fernet.generate_key().decode("ascii"),
        "identifier-hashing": secrets.token_urlsafe(48),
    }
    print("# Store these ciphertext blobs in your secret manager. Plaintext keys are not printed.")
    for purpose, value in values.items():
        print(f"{_KEY_NAMES[purpose]}={_encrypt_string(client, key_id, purpose, value)}")


def wrap_existing_keys() -> None:
    """Wrap existing .env keys without changing them, preserving old encrypted data."""
    key_id = os.getenv("KMS_KEY_ID", "").strip()
    if not key_id:
        raise SystemExit("Set KMS_KEY_ID and AWS_REGION first.")
    client = _client()
    for purpose, env_name in (("database-fields", "DATA_ENCRYPTION_KEY"),
                              ("file-storage", "FILE_ENCRYPTION_KEY"),
                              ("identifier-hashing", "IDENTIFIER_HASH_KEY")):
        value = os.getenv(env_name, "").strip()
        if not value:
            raise SystemExit(f"Missing existing {env_name}; provide the exact key used by the current deployment.")
        print(f"{_KEY_NAMES[purpose]}={_encrypt_string(client, key_id, purpose, value)}")
    print("# These ciphertexts preserve the exact existing application keys. Do not rotate them until data has been re-encrypted.")


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["create-wrapped-keys", "wrap-existing-keys"])
    args=parser.parse_args()
    create_wrapped_keys() if args.command == "create-wrapped-keys" else wrap_existing_keys()
