"""Encrypted file storage for uploaded source PDFs."""
from __future__ import annotations
import os
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken


def _fernet() -> Fernet | None:
    key=os.getenv("FILE_ENCRYPTION_KEY", "").strip()
    if not key:
        return None
    try:return Fernet(key.encode("ascii"))
    except Exception as exc:raise RuntimeError("FILE_ENCRYPTION_KEY is invalid. Generate a Fernet key.") from exc


def encrypt_file(source: Path, destination: Path) -> bool:
    cipher=_fernet()
    destination.parent.mkdir(parents=True,exist_ok=True)
    if cipher is None:
        source.replace(destination)
        try:os.chmod(destination,0o600)
        except OSError:pass
        return False
    temp_destination=destination.with_name(destination.name+".tmp")
    try:
        encrypted=cipher.encrypt(source.read_bytes())
        with temp_destination.open("wb") as handle:
            handle.write(encrypted)
            handle.flush()
            os.fsync(handle.fileno())
        try:os.chmod(temp_destination,0o600)
        except OSError:pass
        os.replace(temp_destination,destination)
        source.unlink(missing_ok=True)
        return True
    except Exception:
        temp_destination.unlink(missing_ok=True)
        raise


def decrypt_file_to_temp(source: Path, destination: Path) -> Path:
    cipher=_fernet()
    if cipher is None:
        return source
    try:
        raw=cipher.decrypt(source.read_bytes())
    except InvalidToken as exc:
        raise RuntimeError("Unable to decrypt stored PDF. Check FILE_ENCRYPTION_KEY and backup integrity.") from exc
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_bytes(raw)
    try:os.chmod(destination,0o600)
    except OSError:pass
    return destination
