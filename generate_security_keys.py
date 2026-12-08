"""Generate independent secrets for DocuSense AI. Keep the output private."""
import secrets
from cryptography.fernet import Fernet
print("DATA_ENCRYPTION_KEY="+Fernet.generate_key().decode())
print("FILE_ENCRYPTION_KEY="+Fernet.generate_key().decode())
print("IDENTIFIER_HASH_KEY="+secrets.token_urlsafe(48))
