"""Load allow-listed application secrets from AWS Secrets Manager at process startup.

The workload should use an IAM role / workload identity. Never put AWS access keys
in the application environment. SecretString must be a JSON object. Values are
loaded into process memory only and are never logged.
"""
from __future__ import annotations
import json, os
from typing import Any

_ALLOWED = {
    "SECRET_KEY", "DATABASE_URL", "REDIS_URL", "GROQ_API_KEY",
    "OIDC_CLIENT_SECRET", "SMTP_PASSWORD", "POSTGRES_PASSWORD", "REDIS_PASSWORD",
    "KMS_DATA_KEY_CIPHERTEXT_B64", "KMS_FILE_KEY_CIPHERTEXT_B64",
    "KMS_IDENTIFIER_KEY_CIPHERTEXT_B64", "IDENTIFIER_HASH_KEY", "METRICS_BEARER_TOKEN",
}


def _parse_secret_payload(raw: str) -> dict[str, str]:
    try:
        value = json.loads(raw)
    except Exception as exc:
        raise RuntimeError("Secrets Manager SecretString must contain a JSON object.") from exc
    if not isinstance(value, dict):
        raise RuntimeError("Secrets Manager secret payload must be a JSON object.")
    output = {}
    for key, item in value.items():
        name = str(key).strip().upper()
        if name not in _ALLOWED:
            continue
        if not isinstance(item, (str, int, float)) or not str(item).strip():
            raise RuntimeError(f"Secrets Manager value {name} must be a non-empty string or number.")
        output[name] = str(item)
    return output


def load_runtime_secrets(required: bool | None = None) -> dict[str, str]:
    secret_id = os.getenv("SECRETS_MANAGER_SECRET_ID", "").strip()
    if required is None:
        required = os.getenv("REQUIRE_SECRETS_MANAGER", "false").lower() in {"1", "true", "yes"}
    if not secret_id:
        if required:
            raise RuntimeError("SECRETS_MANAGER_SECRET_ID is required. Configure an IAM workload role and AWS Secrets Manager secret.")
        return {}
    try:
        import boto3
        client = boto3.client("secretsmanager", region_name=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION"))
        response = client.get_secret_value(SecretId=secret_id)
        raw = response.get("SecretString")
        if not raw and response.get("SecretBinary"):
            raw = response["SecretBinary"].decode("utf-8")
        if not raw:
            raise RuntimeError("Secrets Manager returned an empty secret.")
        secrets = _parse_secret_payload(raw)
        required_keys = {x.strip().upper() for x in os.getenv("SECRETS_MANAGER_REQUIRED_KEYS", "SECRET_KEY,DATABASE_URL,REDIS_URL").split(",") if x.strip()}
        missing = sorted(required_keys - set(secrets))
        if missing:
            raise RuntimeError("Secrets Manager secret is missing required keys: " + ", ".join(missing))
        overwrite = os.getenv("SECRETS_MANAGER_OVERRIDE_ENV", "true").lower() in {"1", "true", "yes"}
        for key, value in secrets.items():
            if overwrite or not os.getenv(key):
                os.environ[key] = value
        return secrets
    except RuntimeError:
        raise
    except Exception as exc:
        # Do not include the AWS exception: providers may include request metadata.
        if required:
            raise RuntimeError("Unable to load required runtime secrets from AWS Secrets Manager. Check IAM permissions, region and secret ID.") from exc
        raise RuntimeError("Secrets Manager is configured but could not be reached; refusing to continue with potentially stale secrets.") from exc
