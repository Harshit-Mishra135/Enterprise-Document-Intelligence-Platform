"""SQLite persistence for DocuSense AI with tenant isolation and encrypted text fields.

SQLite is suitable for a single-node evaluation deployment. For production scale,
move to PostgreSQL and a managed secret/KMS service before processing regulated data.
"""
from __future__ import annotations

import json
import os
import sqlite3
import re
import hashlib
import secrets
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "docusense.db"))).resolve()

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USE_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))
_PG_POOL = None
_PG_POOL_LOCK = __import__("threading").Lock()

def _get_pg_pool():
    global _PG_POOL
    if _PG_POOL is None:
        with _PG_POOL_LOCK:
            if _PG_POOL is None:
                try:
                    from psycopg_pool import ConnectionPool
                except ImportError as exc:
                    raise RuntimeError("PostgreSQL pooling requires psycopg-pool. Install requirements.txt.") from exc
                _PG_POOL = ConnectionPool(
                    conninfo=DATABASE_URL,
                    min_size=max(1, int(os.getenv("PG_POOL_MIN", "2"))),
                    max_size=max(2, int(os.getenv("PG_POOL_MAX", "8"))),
                    timeout=float(os.getenv("PG_POOL_TIMEOUT_SECONDS", "10")),
                    open=False,
                )
                _PG_POOL.open(wait=True, timeout=float(os.getenv("PG_POOL_TIMEOUT_SECONDS", "10")))
    return _PG_POOL


def _argon_hasher():
    try:
        from argon2 import PasswordHasher
        from argon2.low_level import Type
    except ImportError as exc:
        if os.getenv("APP_ENV", "development").lower() in {"prod", "production"}:
            raise RuntimeError("Production password hashing requires argon2-cffi. Install requirements.txt.") from exc
        return None
    return PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16, type=Type.ID)


def _hash_password(password: str) -> str:
    hasher = _argon_hasher()
    if hasher is not None:
        return hasher.hash(password)
    # Development-only compatibility fallback; production fails closed without Argon2id.
    return generate_password_hash(password, method="scrypt")


def _verify_and_upgrade_password(user: dict[str, Any], password: str) -> bool:
    stored = str(user.get("password_hash") or "")
    try:
        if stored.startswith("$argon2id$"):
            hasher = _argon_hasher()
            if hasher is None:
                return False
            valid = hasher.verify(stored, password)
            if valid and hasher.check_needs_rehash(stored):
                with connection() as conn:
                    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hasher.hash(password), user["id"]))
            return bool(valid)
        valid = check_password_hash(stored, password)
        if valid:
            # Upgrade legacy Werkzeug scrypt hashes on the next successful login.
            upgraded = _hash_password(password)
            if upgraded != stored:
                with connection() as conn:
                    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (upgraded, user["id"]))
        return bool(valid)
    except Exception:
        return False


class _PGRow(dict):
    """Dict-compatible row that also supports SQLite-style numeric indexing."""
    def __init__(self, names, values):
        super().__init__(zip(names, values))
        self._values = tuple(values)
    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


class _PGCursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.rowcount = cursor.rowcount
        self.description = cursor.description
        self._names = [x.name if hasattr(x, "name") else x[0] for x in (cursor.description or [])]
    def _row(self, row):
        return None if row is None else _PGRow(self._names, row)
    def fetchone(self): return self._row(self._cursor.fetchone())
    def fetchall(self): return [self._row(x) for x in self._cursor.fetchall()]
    def __iter__(self):
        for row in self._cursor:
            yield self._row(row)


class _PGConnection:
    """Small psycopg adapter for the existing database API's SQL subset."""
    def __init__(self, connection): self._conn = connection
    @staticmethod
    def _sql(sql: str) -> tuple[str, bool]:
        text = str(sql).strip()
        if text.upper().startswith("PRAGMA "):
            return "", False
        ignore = bool(re.match(r"INSERT\s+OR\s+IGNORE\s+INTO\s+", text, re.I))
        if ignore:
            text = re.sub(r"INSERT\s+OR\s+IGNORE\s+INTO\s+", "INSERT INTO ", text, count=1, flags=re.I)
        # SQLite stores our event timestamps as TEXT. Keep PostgreSQL-side
        # comparisons type-consistent by casting generated timestamp expressions.
        text = re.sub(r"datetime\('now',\s*'(-?\d+\s+(?:minutes?|hours?|days?))'\)",
                      lambda m: f"((CURRENT_TIMESTAMP + INTERVAL '{m.group(1)}')::text)", text, flags=re.I)
        text = re.sub(r"datetime\('now',\s*\?\)", "((CURRENT_TIMESTAMP + (%s::interval))::text)", text, flags=re.I)
        text = text.replace("?", "%s")
        if ignore and "ON CONFLICT" not in text.upper():
            text = text.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        return text, True
    def execute(self, sql, params=()):
        translated, run = self._sql(sql)
        if not run: return _PGCursor(self._conn.execute("SELECT 1 WHERE FALSE"))
        cur = self._conn.execute(translated, tuple(params or ()))
        return _PGCursor(cur)
    def executescript(self, script: str):
        # This is used only for controlled schema DDL, not arbitrary user SQL.
        translated = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "BIGSERIAL PRIMARY KEY", script, flags=re.I)
        translated = re.sub(r"TEXT\s+DEFAULT\s+CURRENT_TIMESTAMP", "TEXT DEFAULT (CURRENT_TIMESTAMP::text)", translated, flags=re.I)
        for statement in translated.split(";"):
            if statement.strip(): self._conn.execute(statement)
    def commit(self): self._conn.commit()
    def rollback(self): self._conn.rollback()
    def close(self): self._conn.close()



def _cipher():
    key = os.getenv("DATA_ENCRYPTION_KEY", "").strip()
    if not key:
        return None
    try:
        from cryptography.fernet import Fernet
        return Fernet(key.encode("ascii"))
    except Exception as exc:
        raise RuntimeError("DATA_ENCRYPTION_KEY is invalid. Generate a Fernet key and set it in .env.") from exc


def _enc(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    cipher = _cipher()
    if cipher is None or text.startswith("enc:v1:"):
        return text
    return "enc:v1:" + cipher.encrypt(text.encode("utf-8")).decode("ascii")


def _dec(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if not text.startswith("enc:v1:"):
        return text
    cipher = _cipher()
    if cipher is None:
        raise RuntimeError("Encrypted database content cannot be read: DATA_ENCRYPTION_KEY is missing.")
    return cipher.decrypt(text[7:].encode("ascii")).decode("utf-8")


@contextmanager
def connection() -> Iterator[Any]:
    if USE_POSTGRES:
        pool = _get_pg_pool()
        with pool.connection() as raw:
            conn = _PGConnection(raw)
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        return
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA secure_delete = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_columns(conn, table: str, columns: dict[str, str]) -> None:
    if USE_POSTGRES:
        rows = conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=?", (table,)).fetchall()
        existing = {row["column_name"] for row in rows}
    else:
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    for name, definition in columns.items():
        if name not in existing:
            safe_definition = definition.replace("INTEGER", "BIGINT") if USE_POSTGRES else definition
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {safe_definition}")


def _privacy_hash(value: str) -> str:
    """Create a keyed pseudonym for IP/email/rate-limit identifiers."""
    import hashlib, hmac
    key=(os.getenv("IDENTIFIER_HASH_KEY") or os.getenv("SECRET_KEY") or "docusense-development-only-not-for-production").encode("utf-8")
    return hmac.new(key,str(value or "").encode("utf-8"),hashlib.sha256).hexdigest()


def init_db() -> None:
    if USE_POSTGRES:
        _init_postgres_db()
        return
    with connection() as conn:
        document_info = conn.execute("PRAGMA table_info(documents)").fetchall()
        id_column = next((row for row in document_info if row[1] == "id"), None)
        if id_column and "INT" in str(id_column[2]).upper():
            conn.execute("DROP INDEX IF EXISTS idx_documents_filename")
            conn.execute("DROP INDEX IF EXISTS idx_documents_domain")
            exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='documents_legacy'").fetchone()
            if not exists:
                conn.execute("ALTER TABLE documents RENAME TO documents_legacy")

        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','finance_analyst','clinician','auditor')),
            tenant_id TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, mfa_secret TEXT, mfa_enabled INTEGER NOT NULL DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP, last_login TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
        CREATE TABLE IF NOT EXISTS documents (
            id TEXT PRIMARY KEY, filename TEXT NOT NULL, file_path TEXT NOT NULL,
            file_hash TEXT, file_size_bytes INTEGER DEFAULT 0, page_count INTEGER DEFAULT 0,
            chunk_count INTEGER DEFAULT 0, domain TEXT DEFAULT 'general',
            document_type TEXT DEFAULT 'other', version TEXT DEFAULT 'unspecified',
            access_level TEXT DEFAULT 'Tenant', upload_timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
            status TEXT DEFAULT 'Indexed', owner_user_id TEXT, tenant_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_documents_filename ON documents(filename);
        CREATE INDEX IF NOT EXISTS idx_documents_domain ON documents(domain);
        CREATE TABLE IF NOT EXISTS document_acl (
            document_id TEXT NOT NULL, user_id TEXT NOT NULL,
            permission TEXT NOT NULL DEFAULT 'read' CHECK(permission IN ('read','write')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(document_id,user_id)
        );
        CREATE TABLE IF NOT EXISTS ingestion_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
            domain TEXT DEFAULT 'general', status TEXT NOT NULL CHECK(status IN ('indexed','failed','duplicate')),
            file_size_bytes INTEGER DEFAULT 0, page_count INTEGER DEFAULT 0, chunk_count INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_ingestion_scope ON ingestion_events(tenant_id,user_id,created_at);
        CREATE INDEX IF NOT EXISTS idx_document_acl_user ON document_acl(user_id,document_id);
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY, title TEXT, role TEXT DEFAULT 'Engineer',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP, tenant_id TEXT, user_id TEXT
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, role TEXT,
            content TEXT, sources TEXT, confidence REAL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id,id);
        CREATE TABLE IF NOT EXISTS feedback_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, message_content TEXT,
            rating TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS document_summaries (
            source TEXT PRIMARY KEY, summary TEXT
        );
        CREATE TABLE IF NOT EXISTS secure_document_summaries (
            doc_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, source TEXT NOT NULL, summary TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS entity_graph (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, entity TEXT, relation TEXT
        );
        CREATE TABLE IF NOT EXISTS query_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, query_text TEXT NOT NULL,
            response_text TEXT NOT NULL, latency_ms REAL NOT NULL, sources_cited TEXT,
            domain TEXT DEFAULT 'general', created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            tenant_id TEXT, user_id TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, user_id TEXT,
            action TEXT NOT NULL, resource_type TEXT, resource_id TEXT,
            ip_address TEXT, user_agent TEXT, details_json TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_audit_scope ON audit_events(tenant_id,created_at);
        CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, csrf_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id,tenant_id,expires_at);
        CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
            code_hash TEXT UNIQUE NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, used_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user ON mfa_recovery_codes(user_id,tenant_id,used_at);
        CREATE TABLE IF NOT EXISTS auth_failures (
            id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, ip_address TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_auth_failures ON auth_failures(email,ip_address,created_at);
        CREATE TABLE IF NOT EXISTS rate_limit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, bucket_key TEXT NOT NULL, created_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rate_bucket ON rate_limit_events(bucket_key,created_at);
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
            expires_at INTEGER NOT NULL, used_at INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_password_reset_expiry ON password_reset_tokens(expires_at,used_at);
        CREATE TABLE IF NOT EXISTS audit_chain (
            id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, sequence INTEGER NOT NULL,
            prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL, event_json TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(tenant_id,sequence)
        );
        CREATE INDEX IF NOT EXISTS idx_audit_chain_tenant ON audit_chain(tenant_id,sequence);
        """)
        _ensure_columns(conn, "users", {"mfa_secret":"TEXT", "mfa_enabled":"INTEGER NOT NULL DEFAULT 0"})
        _ensure_columns(conn, "documents", {
            "file_hash":"TEXT", "file_size_bytes":"INTEGER DEFAULT 0", "page_count":"INTEGER DEFAULT 0",
            "chunk_count":"INTEGER DEFAULT 0", "domain":"TEXT DEFAULT 'general'", "document_type":"TEXT DEFAULT 'other'",
            "version":"TEXT DEFAULT 'unspecified'", "access_level":"TEXT DEFAULT 'Tenant'",
            "upload_timestamp":"TEXT", "status":"TEXT DEFAULT 'Indexed'", "owner_user_id":"TEXT", "tenant_id":"TEXT"
        })
        _ensure_columns(conn, "sessions", {"tenant_id":"TEXT", "user_id":"TEXT"})
        _ensure_columns(conn, "query_logs", {"tenant_id":"TEXT", "user_id":"TEXT"})
        conn.execute("CREATE INDEX IF NOT EXISTS idx_documents_tenant ON documents(tenant_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_documents_hash_tenant ON documents(tenant_id,file_hash)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_scope ON sessions(tenant_id,user_id,created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_query_logs_scope ON query_logs(tenant_id,user_id,id)")
        # Older local builds stored raw email/IP values for failed sign-in attempts.
        for failure in conn.execute("SELECT id,email,ip_address FROM auth_failures").fetchall():
            email_value=str(failure["email"] or "")
            ip_value=str(failure["ip_address"] or "")
            if len(email_value)!=64 or any(ch not in "0123456789abcdef" for ch in email_value.lower()):
                email_value=_privacy_hash(email_value.strip().lower())
            if ip_value and not ip_value.startswith(("sha256:","hmac:")):
                ip_value="hmac:"+_privacy_hash(ip_value)
            conn.execute("UPDATE auth_failures SET email=?,ip_address=? WHERE id=?",(email_value,ip_value,failure["id"]))
        for bucket in conn.execute("SELECT id,bucket_key FROM rate_limit_events").fetchall():
            bucket_value=str(bucket["bucket_key"] or "")
            if len(bucket_value)!=64 or any(ch not in "0123456789abcdef" for ch in bucket_value.lower()):
                conn.execute("UPDATE rate_limit_events SET bucket_key=? WHERE id=?",(_privacy_hash(bucket_value),bucket["id"]))
        for event in conn.execute("SELECT id,ip_address FROM audit_events WHERE ip_address IS NOT NULL").fetchall():
            ip_value=str(event["ip_address"] or "")
            if ip_value and not ip_value.startswith("hmac:"):
                conn.execute("UPDATE audit_events SET ip_address=? WHERE id=?",("hmac:"+_privacy_hash(ip_value),event["id"]))
        legacy_exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='documents_legacy'").fetchone()
        if legacy_exists:
            legacy_columns = {row[1] for row in conn.execute("PRAGMA table_info(documents_legacy)").fetchall()}
            select_columns = [c for c in ("id","filename","file_path","file_size_kb","page_count","chunk_count","upload_timestamp","status") if c in legacy_columns]
            for row in conn.execute(f"SELECT {', '.join(select_columns)} FROM documents_legacy").fetchall():
                old = dict(zip(select_columns, row))
                doc_id = f"legacy-{old['id']}"
                conn.execute("""INSERT OR IGNORE INTO documents
                    (id,filename,file_path,file_size_bytes,page_count,chunk_count,upload_timestamp,status)
                    VALUES(?,?,?,?,?,?,?,?)""", (doc_id, old.get("filename","unknown"), old.get("file_path",""),
                    int(float(old.get("file_size_kb") or 0)*1024), int(old.get("page_count") or 0),
                    int(old.get("chunk_count") or 0), old.get("upload_timestamp"), old.get("status","Legacy")))


def _init_postgres_db() -> None:
    """Create/migrate the application schema on PostgreSQL (production backend)."""
    schema = """
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin','finance_analyst','clinician','auditor')),
      tenant_id TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, mfa_secret TEXT, mfa_enabled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP, last_login TEXT);
    CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY, filename TEXT NOT NULL, file_path TEXT NOT NULL, file_hash TEXT,
      file_size_bytes BIGINT DEFAULT 0, page_count BIGINT DEFAULT 0, chunk_count BIGINT DEFAULT 0,
      domain TEXT DEFAULT 'general', document_type TEXT DEFAULT 'other', version TEXT DEFAULT 'unspecified',
      access_level TEXT DEFAULT 'Tenant', upload_timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
      status TEXT DEFAULT 'Indexed', owner_user_id TEXT, tenant_id TEXT);
    CREATE INDEX IF NOT EXISTS idx_documents_filename ON documents(filename);
    CREATE INDEX IF NOT EXISTS idx_documents_domain ON documents(domain);
    CREATE INDEX IF NOT EXISTS idx_documents_tenant ON documents(tenant_id);
    CREATE INDEX IF NOT EXISTS idx_documents_hash_tenant ON documents(tenant_id,file_hash);
    CREATE TABLE IF NOT EXISTS document_acl (document_id TEXT NOT NULL, user_id TEXT NOT NULL,
      permission TEXT NOT NULL DEFAULT 'read' CHECK(permission IN ('read','write')),
      created_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(document_id,user_id));
    CREATE INDEX IF NOT EXISTS idx_document_acl_user ON document_acl(user_id,document_id);
    CREATE TABLE IF NOT EXISTS ingestion_events (id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
      domain TEXT DEFAULT 'general', status TEXT NOT NULL CHECK(status IN ('indexed','failed','duplicate')),
      file_size_bytes BIGINT DEFAULT 0, page_count BIGINT DEFAULT 0, chunk_count BIGINT DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE INDEX IF NOT EXISTS idx_ingestion_scope ON ingestion_events(tenant_id,user_id,created_at);
    CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, title TEXT, role TEXT DEFAULT 'Engineer',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP, tenant_id TEXT, user_id TEXT);
    CREATE INDEX IF NOT EXISTS idx_sessions_scope ON sessions(tenant_id,user_id,created_at);
    CREATE TABLE IF NOT EXISTS messages (id BIGSERIAL PRIMARY KEY, session_id TEXT, role TEXT,
      content TEXT, sources TEXT, confidence REAL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id,id);
    CREATE TABLE IF NOT EXISTS feedback_logs (id BIGSERIAL PRIMARY KEY, session_id TEXT, message_content TEXT,
      rating TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS document_summaries (source TEXT PRIMARY KEY, summary TEXT);
    CREATE TABLE IF NOT EXISTS secure_document_summaries (doc_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, source TEXT NOT NULL, summary TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS entity_graph (id BIGSERIAL PRIMARY KEY, source TEXT, entity TEXT, relation TEXT);
    CREATE TABLE IF NOT EXISTS query_logs (id BIGSERIAL PRIMARY KEY, session_id TEXT, query_text TEXT NOT NULL,
      response_text TEXT NOT NULL, latency_ms REAL NOT NULL, sources_cited TEXT,
      domain TEXT DEFAULT 'general', created_at TEXT DEFAULT CURRENT_TIMESTAMP, tenant_id TEXT, user_id TEXT);
    CREATE INDEX IF NOT EXISTS idx_query_logs_scope ON query_logs(tenant_id,user_id,id);
    CREATE TABLE IF NOT EXISTS audit_events (id BIGSERIAL PRIMARY KEY, tenant_id TEXT, user_id TEXT,
      action TEXT NOT NULL, resource_type TEXT, resource_id TEXT, ip_address TEXT, user_agent TEXT,
      details_json TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE INDEX IF NOT EXISTS idx_audit_scope ON audit_events(tenant_id,created_at);
    CREATE TABLE IF NOT EXISTS auth_sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
      csrf_hash TEXT NOT NULL, created_at BIGINT NOT NULL, last_seen_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, revoked_at BIGINT);
    CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id,tenant_id,expires_at);
    CREATE TABLE IF NOT EXISTS mfa_recovery_codes (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
      code_hash TEXT UNIQUE NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP, used_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_mfa_recovery_user ON mfa_recovery_codes(user_id,tenant_id,used_at);
    CREATE TABLE IF NOT EXISTS auth_failures (id BIGSERIAL PRIMARY KEY, email TEXT NOT NULL, ip_address TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE INDEX IF NOT EXISTS idx_auth_failures ON auth_failures(email,ip_address,created_at);
    CREATE TABLE IF NOT EXISTS rate_limit_events (id BIGSERIAL PRIMARY KEY, bucket_key TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_rate_bucket ON rate_limit_events(bucket_key,created_at);
    CREATE TABLE IF NOT EXISTS security_meta (key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, user_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
      expires_at BIGINT NOT NULL, used_at BIGINT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE INDEX IF NOT EXISTS idx_password_reset_expiry ON password_reset_tokens(expires_at,used_at);
    CREATE TABLE IF NOT EXISTS audit_chain (
      id BIGSERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, sequence BIGINT NOT NULL,
      prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL, event_json TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(tenant_id,sequence));
    CREATE INDEX IF NOT EXISTS idx_audit_chain_tenant ON audit_chain(tenant_id,sequence);
    """
    with connection() as conn:
        conn.executescript(schema)
        _ensure_columns(conn, "users", {"mfa_secret":"TEXT", "mfa_enabled":"INTEGER NOT NULL DEFAULT 0"})
        _ensure_columns(conn, "documents", {
          "file_hash":"TEXT", "file_size_bytes":"BIGINT DEFAULT 0", "page_count":"BIGINT DEFAULT 0",
          "chunk_count":"BIGINT DEFAULT 0", "domain":"TEXT DEFAULT 'general'", "document_type":"TEXT DEFAULT 'other'",
          "version":"TEXT DEFAULT 'unspecified'", "access_level":"TEXT DEFAULT 'Tenant'",
          "upload_timestamp":"TEXT", "status":"TEXT DEFAULT 'Indexed'", "owner_user_id":"TEXT", "tenant_id":"TEXT"})
        _ensure_columns(conn, "sessions", {"tenant_id":"TEXT", "user_id":"TEXT"})
        _ensure_columns(conn, "query_logs", {"tenant_id":"TEXT", "user_id":"TEXT"})


def validate_password_strength(password: str) -> None:
    if (len(password) < 12 or len(password) > 256 or
        not any(c.islower() for c in password) or not any(c.isupper() for c in password) or
        not any(c.isdigit() for c in password) or not any(not c.isalnum() for c in password)):
        raise ValueError("Use 12–256 characters with uppercase, lowercase, number and symbol.")


def update_user_password(user_id: str, password: str) -> None:
    validate_password_strength(password)
    password_hash=_hash_password(password)
    with connection() as conn:
        cur=conn.execute("UPDATE users SET password_hash=? WHERE id=?",(password_hash,user_id))
        if cur.rowcount != 1:raise ValueError("Account not found.")


def reset_user_mfa(user_id: str, tenant_id: str) -> bool:
    with connection() as conn:
        cur=conn.execute("UPDATE users SET mfa_secret=NULL,mfa_enabled=0 WHERE id=? AND tenant_id=?",(user_id,tenant_id))
        if cur.rowcount == 1:
            conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id=? AND tenant_id=?",(user_id,tenant_id))
        return cur.rowcount == 1


def create_user(email: str, password: str, role: str, tenant_id: str) -> dict[str, Any]:
    import uuid
    email = email.strip().lower()
    validate_password_strength(password)
    if "@" not in email or "." not in email.split("@")[-1]:
        raise ValueError("Enter a valid email address.")
    if role not in {"admin","finance_analyst","clinician","auditor"}:
        raise ValueError("Unsupported role.")
    user_id = str(uuid.uuid4())
    password_hash = _hash_password(password)
    with connection() as conn:
        conn.execute("INSERT INTO users(id,email,password_hash,role,tenant_id) VALUES(?,?,?,?,?)",
                     (user_id,email,password_hash,role,tenant_id))
    return {"id":user_id,"email":email,"role":role,"tenant_id":tenant_id,"is_active":True}


def get_user_by_email(email: str) -> dict[str, Any] | None:
    with connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE email=?",(email.strip().lower(),)).fetchone()
        user=dict(row) if row else None
    if user and user.get("mfa_secret"):
        user["mfa_secret"]=_dec(user["mfa_secret"])
    return user


def get_user(user_id: str) -> dict[str, Any] | None:
    with connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE id=?",(user_id,)).fetchone()
        user=dict(row) if row else None
    if user and user.get("mfa_secret"):
        user["mfa_secret"]=_dec(user["mfa_secret"])
    return user


def verify_user_password(user: dict[str, Any], password: str) -> bool:
    return _verify_and_upgrade_password(user, password)


def update_last_login(user_id: str) -> None:
    with connection() as conn:
        conn.execute("UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE id=?",(user_id,))


def list_users(tenant_id: str) -> list[dict[str, Any]]:
    with connection() as conn:
        rows=conn.execute("SELECT id,email,role,tenant_id,is_active,mfa_enabled,created_at,last_login FROM users WHERE tenant_id=? ORDER BY created_at",(tenant_id,)).fetchall()
        return [dict(r) for r in rows]


def set_user_active(user_id: str, tenant_id: str, active: bool) -> bool:
    with connection() as conn:
        cur=conn.execute("UPDATE users SET is_active=? WHERE id=? AND tenant_id=?",(1 if active else 0,user_id,tenant_id))
        return cur.rowcount > 0


def bind_legacy_data_to_tenant(tenant_id: str, owner_user_id: str) -> None:
    """Assign pre-auth single-user data to the first bootstrapped admin tenant."""
    with connection() as conn:
        conn.execute("UPDATE documents SET tenant_id=?,owner_user_id=? WHERE tenant_id IS NULL",(tenant_id,owner_user_id))
        conn.execute("UPDATE sessions SET tenant_id=?,user_id=? WHERE tenant_id IS NULL",(tenant_id,owner_user_id))
        conn.execute("UPDATE query_logs SET tenant_id=?,user_id=? WHERE tenant_id IS NULL",(tenant_id,owner_user_id))


def count_users() -> int:
    with connection() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])


def _sha256_hex(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def create_auth_session(token: str, csrf_token: str, user_id: str, tenant_id: str, expires_at: int) -> None:
    import time
    now=int(time.time())
    with connection() as conn:
        conn.execute("DELETE FROM auth_sessions WHERE expires_at < ? OR revoked_at IS NOT NULL", (now-86400,))
        conn.execute("INSERT INTO auth_sessions(token_hash,user_id,tenant_id,csrf_hash,created_at,last_seen_at,expires_at) VALUES(?,?,?,?,?,?,?)",
                     (_sha256_hex(token),user_id,tenant_id,_sha256_hex(csrf_token),now,now,int(expires_at)))


def validate_and_touch_auth_session(token: str, csrf_token: str, user_id: str, tenant_id: str, expires_at: int) -> bool:
    import time
    now=int(time.time())
    with connection() as conn:
        cur=conn.execute("UPDATE auth_sessions SET last_seen_at=?,expires_at=? WHERE token_hash=? AND user_id=? AND tenant_id=? AND csrf_hash=? AND revoked_at IS NULL AND expires_at>?",
                         (now,int(expires_at),_sha256_hex(token),user_id,tenant_id,_sha256_hex(csrf_token),now))
        return cur.rowcount == 1


def revoke_auth_session(token: str | None) -> None:
    if not token:return
    with connection() as conn:
        conn.execute("UPDATE auth_sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",(__import__("time").time_ns()//1_000_000_000,_sha256_hex(token)))


def revoke_user_auth_sessions(user_id: str, tenant_id: str) -> int:
    now=__import__("time").time_ns()//1_000_000_000
    with connection() as conn:
        cur=conn.execute("UPDATE auth_sessions SET revoked_at=? WHERE user_id=? AND tenant_id=? AND revoked_at IS NULL",(now,user_id,tenant_id))
        return cur.rowcount


def record_auth_failure(email: str, ip: str) -> None:
    with connection() as conn:
        conn.execute("INSERT INTO auth_failures(email,ip_address) VALUES(?,?)",(_privacy_hash(email.strip().lower()),"hmac:"+_privacy_hash(ip)))
        conn.execute("DELETE FROM auth_failures WHERE created_at < datetime('now','-2 days')")


def auth_is_locked(email: str, ip: str, limit: int = 8, minutes: int = 15) -> bool:
    with connection() as conn:
        row=conn.execute("SELECT COUNT(*) FROM auth_failures WHERE email=? AND ip_address=? AND created_at >= datetime('now',?)",
                         (_privacy_hash(email.strip().lower()),"hmac:"+_privacy_hash(ip),f"-{minutes} minutes")).fetchone()
        return int(row[0]) >= limit


def clear_auth_failures(email: str, ip: str) -> None:
    with connection() as conn:
        conn.execute("DELETE FROM auth_failures WHERE email=? AND ip_address=?",(_privacy_hash(email.strip().lower()),"hmac:"+_privacy_hash(ip)))


def allow_rate(bucket_key: str, limit: int, window_seconds: int) -> bool:
    import time
    bucket_key=_privacy_hash(bucket_key)
    now=time.time(); cutoff=now-window_seconds
    with connection() as conn:
        conn.execute("DELETE FROM rate_limit_events WHERE created_at < ?",(cutoff-3600,))
        count=conn.execute("SELECT COUNT(*) FROM rate_limit_events WHERE bucket_key=? AND created_at>=?",(bucket_key,cutoff)).fetchone()[0]
        if int(count) >= limit:
            return False
        conn.execute("INSERT INTO rate_limit_events(bucket_key,created_at) VALUES(?,?)",(bucket_key,now))
        return True


def audit_event(*, tenant_id: str | None, user_id: str | None, action: str,
                resource_type: str | None = None, resource_id: str | None = None,
                ip_address: str | None = None, user_agent: str | None = None,
                details: dict[str, Any] | None = None) -> None:
    # Detailed metadata is encrypted at rest. The chain contains only a digest,
    # preventing PHI/PII from being copied into the append-only integrity ledger.
    details = details or {}
    canonical_details = json.dumps(details, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    details_digest = hashlib.sha256(canonical_details.encode("utf-8")).hexdigest()
    event = {
        "tenant_id": tenant_id, "user_id": user_id, "action": action,
        "resource_type": resource_type, "resource_id": resource_id,
        "ip_address": ("hmac:" + _privacy_hash(ip_address) if ip_address else None),
        "user_agent": (user_agent or "")[:300], "details_sha256": details_digest,
    }
    event_json = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    with connection() as conn:
        conn.execute("INSERT INTO audit_events(tenant_id,user_id,action,resource_type,resource_id,ip_address,user_agent,details_json) VALUES(?,?,?,?,?,?,?,?)",
            (tenant_id,user_id,action,resource_type,resource_id,event["ip_address"],event["user_agent"],_enc(canonical_details)))
        if tenant_id:
            if USE_POSTGRES:
                conn.execute("SELECT pg_advisory_xact_lock(hashtext(?))", (tenant_id,))
            last=conn.execute("SELECT sequence,event_hash FROM audit_chain WHERE tenant_id=? ORDER BY sequence DESC LIMIT 1",(tenant_id,)).fetchone()
            sequence=int(last["sequence"])+1 if last else 1
            prev_hash=str(last["event_hash"]) if last else "0"*64
            event_hash=hashlib.sha256((prev_hash+"\n"+event_json).encode("utf-8")).hexdigest()
            conn.execute("INSERT INTO audit_chain(tenant_id,sequence,prev_hash,event_hash,event_json) VALUES(?,?,?,?,?)",
                (tenant_id,sequence,prev_hash,event_hash,event_json))


def verify_audit_chain(tenant_id: str) -> dict[str, Any]:
    with connection() as conn:
        rows=conn.execute("SELECT sequence,prev_hash,event_hash,event_json FROM audit_chain WHERE tenant_id=? ORDER BY sequence",(tenant_id,)).fetchall()
    previous="0"*64
    for expected,row in enumerate(rows,1):
        event_json=str(row["event_json"])
        computed=hashlib.sha256((previous+"\n"+event_json).encode("utf-8")).hexdigest()
        if int(row["sequence"])!=expected or str(row["prev_hash"])!=previous or not secrets.compare_digest(computed,str(row["event_hash"])):
            return {"valid":False,"checked_events":expected-1,"failed_sequence":int(row["sequence"])}
        previous=str(row["event_hash"])
    return {"valid":True,"checked_events":len(rows),"latest_hash":previous}


def list_audit_events(tenant_id: str, limit: int = 200) -> list[dict[str, Any]]:
    with connection() as conn:
        rows=conn.execute("SELECT id,user_id,action,resource_type,resource_id,ip_address,user_agent,details_json,created_at FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT ?",(tenant_id,max(1,min(limit,500)))).fetchall()
        out=[]
        for r in rows:
            item=dict(r)
            try:item["details"]=json.loads(_dec(item.pop("details_json") or "{}"))
            except Exception:item["details"]={}
            out.append(item)
        return out


def log_ingestion_event(*, tenant_id: str, user_id: str, domain: str, status: str,
                        file_size_bytes: int = 0, page_count: int = 0, chunk_count: int = 0) -> None:
    """Record an upload outcome without storing filenames, PDF text, or personal content."""
    if status not in {"indexed", "failed", "duplicate"}:
        raise ValueError("Invalid ingestion status.")
    with connection() as conn:
        conn.execute(
            "INSERT INTO ingestion_events(tenant_id,user_id,domain,status,file_size_bytes,page_count,chunk_count) VALUES(?,?,?,?,?,?,?)",
            (tenant_id, user_id, (domain or "general")[:32], status, max(0, int(file_size_bytes or 0)),
             max(0, int(page_count or 0)), max(0, int(chunk_count or 0)))
        )


def save_document_record(*, doc_id: str, filename: str, file_path: str, file_hash: str,
    file_size_bytes: int, page_count: int, chunk_count: int, domain: str,
    document_type: str, version: str, access_level: str, owner_user_id: str, tenant_id: str) -> None:
    with connection() as conn:
        conn.execute("""INSERT INTO documents(id,filename,file_path,file_hash,file_size_bytes,page_count,chunk_count,
        domain,document_type,version,access_level,status,owner_user_id,tenant_id)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,'Indexed',?,?)""",
        (doc_id,filename,file_path,file_hash,file_size_bytes,page_count,chunk_count,domain,document_type,version,access_level,owner_user_id,tenant_id))


def get_documents_for_user(user_id: str, tenant_id: str, role: str) -> list[dict[str, Any]]:
    domain_clause = ""
    params: list[Any] = [tenant_id]
    if role == "finance_analyst": domain_clause = " AND d.domain IN ('finance','general')"
    elif role == "clinician": domain_clause = " AND d.domain IN ('healthcare','general')"
    sql = """SELECT d.id,d.filename,d.file_size_bytes,d.page_count,d.chunk_count,d.domain,d.document_type,d.version,
             d.access_level,d.upload_timestamp,d.status,d.owner_user_id,d.tenant_id
             FROM documents d WHERE d.tenant_id=? AND (
               ?='admin' OR d.access_level IN ('Tenant','Public') OR d.owner_user_id=? OR
               EXISTS(SELECT 1 FROM document_acl a WHERE a.document_id=d.id AND a.user_id=? AND a.permission IN ('read','write'))
             )""" + domain_clause + " ORDER BY d.upload_timestamp DESC,d.id DESC"
    params.extend([role,user_id,user_id])
    with connection() as conn:
        return [dict(r) for r in conn.execute(sql,params).fetchall()]


def get_accessible_document_ids(user_id: str, tenant_id: str, role: str) -> list[str]:
    return [str(d["id"]) for d in get_documents_for_user(user_id,tenant_id,role)]


def get_document_scoped(doc_id: str, user_id: str, tenant_id: str, role: str) -> dict[str, Any] | None:
    docs=get_documents_for_user(user_id,tenant_id,role)
    allowed={d["id"] for d in docs}
    if doc_id not in allowed: return None
    with connection() as conn:
        row=conn.execute("SELECT * FROM documents WHERE id=? AND tenant_id=?",(doc_id,tenant_id)).fetchone()
        return dict(row) if row else None


def get_tenant_storage_bytes(tenant_id: str) -> int:
    with connection() as conn:
        row=conn.execute("SELECT COALESCE(SUM(file_size_bytes),0) FROM documents WHERE tenant_id=?",(tenant_id,)).fetchone()
        return int(row[0] or 0)


def get_document_by_hash(file_hash: str, tenant_id: str | None = None) -> dict[str, Any] | None:
    with connection() as conn:
        if tenant_id:
            row=conn.execute("SELECT * FROM documents WHERE file_hash=? AND tenant_id=? LIMIT 1",(file_hash,tenant_id)).fetchone()
        else:
            row=conn.execute("SELECT * FROM documents WHERE file_hash=? LIMIT 1",(file_hash,)).fetchone()
        return dict(row) if row else None


def delete_document_record_scoped(doc_id: str, tenant_id: str) -> dict[str, Any] | None:
    with connection() as conn:
        row=conn.execute("SELECT * FROM documents WHERE id=? AND tenant_id=?",(doc_id,tenant_id)).fetchone()
        if row is None:return None
        conn.execute("DELETE FROM documents WHERE id=? AND tenant_id=?",(doc_id,tenant_id))
        conn.execute("DELETE FROM secure_document_summaries WHERE doc_id=?",(doc_id,))
        conn.execute("DELETE FROM document_acl WHERE document_id=?",(doc_id,))
        return dict(row)


def save_summary(source: str, summary: str, doc_id: str | None = None, tenant_id: str | None = None) -> None:
    if doc_id and tenant_id:
        with connection() as conn:
            conn.execute("INSERT INTO secure_document_summaries(doc_id,tenant_id,source,summary) VALUES(?,?,?,?) ON CONFLICT(doc_id) DO UPDATE SET source=excluded.source,summary=excluded.summary,tenant_id=excluded.tenant_id",
                         (doc_id,tenant_id,source,_enc(summary)))
    else:
        with connection() as conn:
            conn.execute("INSERT INTO document_summaries(source,summary) VALUES(?,?) ON CONFLICT(source) DO UPDATE SET summary=excluded.summary",(source,_enc(summary)))


def list_summaries_for_docs(doc_ids: list[str]) -> dict[str,str]:
    if not doc_ids:return {}
    placeholders=",".join("?" for _ in doc_ids)
    with connection() as conn:
        rows=conn.execute(f"SELECT source,summary FROM secure_document_summaries WHERE doc_id IN ({placeholders})",doc_ids).fetchall()
    out={}
    for r in rows:
        try:out[r["source"]]=_dec(r["summary"])
        except Exception:out[r["source"]]="[Encrypted summary unavailable]"
    return out


def save_message(session_id: str, role: str, content: str, sources: list[dict[str, Any]] | list[str] | None = None, confidence: float | None = None) -> None:
    with connection() as conn:
        conn.execute("INSERT INTO messages(session_id,role,content,sources,confidence,created_at) VALUES(?,?,?,?,?,CURRENT_TIMESTAMP)",
                     (session_id,role,_enc(content),_enc(sources or []),confidence))


def _session_belongs(session_id: str, tenant_id: str, user_id: str) -> bool:
    with connection() as conn:
        return conn.execute("SELECT 1 FROM sessions WHERE id=? AND tenant_id=? AND user_id=?",(session_id,tenant_id,user_id)).fetchone() is not None


def create_session(session_id: str, title: str, role: str, tenant_id: str, user_id: str) -> None:
    with connection() as conn:
        conn.execute("INSERT OR IGNORE INTO sessions(id,title,role,tenant_id,user_id) VALUES(?,?,?,?,?)",(session_id,title,role,tenant_id,user_id))


def get_session(session_id: str, tenant_id: str, user_id: str) -> dict[str,Any] | None:
    with connection() as conn:
        row=conn.execute("SELECT * FROM sessions WHERE id=? AND tenant_id=? AND user_id=?",(session_id,tenant_id,user_id)).fetchone()
        return dict(row) if row else None


def list_sessions(tenant_id: str, user_id: str) -> list[dict[str,Any]]:
    with connection() as conn:
        return [dict(r) for r in conn.execute("SELECT id,title,role,created_at FROM sessions WHERE tenant_id=? AND user_id=? ORDER BY created_at DESC",(tenant_id,user_id)).fetchall()]


def get_messages(session_id: str, tenant_id: str, user_id: str) -> list[dict[str,Any]]:
    if not _session_belongs(session_id,tenant_id,user_id):return []
    with connection() as conn:
        rows=conn.execute("SELECT * FROM messages WHERE session_id=? ORDER BY id",(session_id,)).fetchall()
    results=[]
    for row in rows:
        item=dict(row)
        item["content"]=_dec(item.get("content"))
        try:item["sources"]=json.loads(_dec(item.get("sources") or "[]"))
        except Exception:item["sources"]=[]
        results.append(item)
    return results


def save_feedback(session_id: str, message_content: str, rating: str) -> None:
    with connection() as conn:
        conn.execute("INSERT INTO feedback_logs(session_id,message_content,rating) VALUES(?,?,?)",(session_id,_enc(message_content),rating))


def log_query_interaction(session_id: str, query: str, response: str, latency_ms: float,
                          sources: list[dict[str, Any]], domain: str, tenant_id: str, user_id: str) -> None:
    with connection() as conn:
        conn.execute("""INSERT INTO query_logs(session_id,query_text,response_text,latency_ms,sources_cited,domain,created_at,tenant_id,user_id)
        VALUES(?,?,?,?,?,?,CURRENT_TIMESTAMP,?,?)""",(session_id,_enc(query),_enc(response),float(latency_ms),_enc(sources),domain,tenant_id,user_id))


def get_dashboard_metrics(tenant_id: str, user_id: str) -> dict[str, Any]:
    with connection() as conn:
        doc=conn.execute("SELECT COUNT(*) n,COALESCE(SUM(page_count),0) pages,COALESCE(SUM(chunk_count),0) chunks FROM documents WHERE tenant_id=?",(tenant_id,)).fetchone()
        queries=conn.execute("SELECT COUNT(*) n,COALESCE(AVG(latency_ms),0) avg_ms FROM query_logs WHERE tenant_id=? AND user_id=?",(tenant_id,user_id)).fetchone()
        recent_docs=conn.execute("SELECT filename,page_count,chunk_count,upload_timestamp,status,domain FROM documents WHERE tenant_id=? ORDER BY upload_timestamp DESC,id DESC LIMIT 5",(tenant_id,)).fetchall()
        recent_queries=conn.execute("SELECT latency_ms,created_at timestamp,domain FROM query_logs WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT 5",(tenant_id,user_id)).fetchall()
        return {"total_documents":doc["n"],"total_pages":doc["pages"],"total_chunks":doc["chunks"],"total_queries":queries["n"],
                "avg_latency_ms":round(float(queries["avg_ms"]),2),"recent_documents":[dict(r) for r in recent_docs],"recent_queries":[dict(r) for r in recent_queries]}


def list_audit_events_for_user(tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
    return list_audit_events(tenant_id,limit)


def revoke_document_access(document_id: str, user_id: str) -> bool:
    with connection() as conn:
        cur=conn.execute("DELETE FROM document_acl WHERE document_id=? AND user_id=?",(document_id,user_id))
        return cur.rowcount > 0


def grant_document_access(document_id: str, user_id: str, permission: str = "read") -> None:
    with connection() as conn:
        conn.execute("INSERT INTO document_acl(document_id,user_id,permission) VALUES(?,?,?) ON CONFLICT(document_id,user_id) DO UPDATE SET permission=excluded.permission",
                     (document_id,user_id,permission))


def encrypt_legacy_content() -> int:
    """Encrypt legacy plaintext conversation/query/feedback fields once a key is configured."""
    if USE_POSTGRES:
        return 0  # Postgres installations must be migrated via the encrypted migration utility.
    if _cipher() is None:return 0
    changed=0
    with connection() as conn:
        tables={r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for table, columns in {
            "messages":["content","sources"],
            "query_logs":["query_text","response_text","sources_cited"],
            "feedback_logs":["message_content"],
            "document_summaries":["summary"],
        }.items():
            if table not in tables:continue
            select_cols=", ".join(["rowid AS _rowid_"]+columns)
            rows=conn.execute(f"SELECT {select_cols} FROM {table}").fetchall()
            for row in rows:
                updates={c:_enc(row[c]) for c in columns if row[c] is not None and not str(row[c]).startswith("enc:v1:")}
                if updates:
                    set_sql=", ".join(f"{c}=?" for c in updates)
                    conn.execute(f"UPDATE {table} SET {set_sql} WHERE rowid=?",(*updates.values(),row["_rowid_"]))
                    changed+=len(updates)
        conn.execute("CREATE TABLE IF NOT EXISTS security_meta(key TEXT PRIMARY KEY,value TEXT)")
        conn.execute("INSERT INTO security_meta(key,value) VALUES('legacy_content_encrypted',CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    return changed


def get_all_document_records() -> list[dict[str,Any]]:
    with connection() as conn:return [dict(r) for r in conn.execute("SELECT * FROM documents").fetchall()]


def update_document_file_path(doc_id: str, file_path: str) -> None:
    with connection() as conn:conn.execute("UPDATE documents SET file_path=? WHERE id=?",(file_path,doc_id))


def set_user_mfa_secret(user_id: str, secret: str) -> None:
    with connection() as conn:
        conn.execute("UPDATE users SET mfa_secret=?,mfa_enabled=0 WHERE id=?",(_enc(secret),user_id))
        conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id=?",(user_id,))

def enable_user_mfa(user_id: str) -> None:
    with connection() as conn:conn.execute("UPDATE users SET mfa_enabled=1 WHERE id=? AND mfa_secret IS NOT NULL",(user_id,))


def replace_mfa_recovery_codes(user_id: str, tenant_id: str, codes: list[str]) -> None:
    """Replace one-time MFA recovery codes with irreversible SHA-256 hashes."""
    import uuid
    hashes=[]
    for code in codes:
        normalized=str(code or "").strip().replace("-","").upper()
        if not normalized or len(normalized)>64:
            raise ValueError("Invalid MFA recovery code.")
        hashes.append(hashlib.sha256(normalized.encode("utf-8")).hexdigest())
    if len(hashes)!=len(set(hashes)):
        raise ValueError("MFA recovery codes must be unique.")
    with connection() as conn:
        conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id=? AND tenant_id=?",(user_id,tenant_id))
        for code_hash in hashes:
            conn.execute("INSERT INTO mfa_recovery_codes(id,user_id,tenant_id,code_hash) VALUES(?,?,?,?)",
                         (str(uuid.uuid4()),user_id,tenant_id,code_hash))

def consume_mfa_recovery_code(user_id: str, tenant_id: str, code: str) -> bool:
    """Atomically consume a one-time recovery code. The plaintext is never persisted."""
    normalized=str(code or "").strip().replace("-","").upper()
    if not normalized or len(normalized)>64:return False
    code_hash=hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    from datetime import datetime, timezone
    now=datetime.now(timezone.utc).isoformat()
    with connection() as conn:
        cur=conn.execute("UPDATE mfa_recovery_codes SET used_at=? WHERE user_id=? AND tenant_id=? AND code_hash=? AND used_at IS NULL",
                         (now,user_id,tenant_id,code_hash))
        return cur.rowcount==1

def count_mfa_recovery_codes(user_id: str, tenant_id: str) -> int:
    with connection() as conn:
        row=conn.execute("SELECT COUNT(*) FROM mfa_recovery_codes WHERE user_id=? AND tenant_id=? AND used_at IS NULL",
                         (user_id,tenant_id)).fetchone()
        return int(row[0] or 0)



def create_password_reset_token(token_hash: str, user_id: str, tenant_id: str, expires_at: int) -> None:
    import uuid, time
    with connection() as conn:
        conn.execute("DELETE FROM password_reset_tokens WHERE expires_at<? OR used_at IS NOT NULL", (int(time.time())-86400,))
        conn.execute("INSERT INTO password_reset_tokens(id,token_hash,user_id,tenant_id,expires_at) VALUES(?,?,?,?,?)",
                     (str(uuid.uuid4()), token_hash, user_id, tenant_id, int(expires_at)))


def consume_password_reset_token(token_hash: str, new_password: str) -> dict[str, str] | None:
    import time
    validate_password_strength(new_password)
    password_hash=_hash_password(new_password)
    now=int(time.time())
    with connection() as conn:
        row=conn.execute("SELECT id,user_id,tenant_id FROM password_reset_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>?",
                         (token_hash,now)).fetchone()
        if not row:return None
        # Claim the single-use token first. The transaction rolls back if the
        # account update fails, so concurrent requests cannot both reset it.
        claimed=conn.execute("UPDATE password_reset_tokens SET used_at=? WHERE id=? AND used_at IS NULL AND expires_at>?",
                             (now,row["id"],now))
        if claimed.rowcount != 1:return None
        user_id, tenant_id = str(row["user_id"]), str(row["tenant_id"])
        cur=conn.execute("UPDATE users SET password_hash=? WHERE id=? AND tenant_id=? AND is_active=1",(password_hash,user_id,tenant_id))
        if cur.rowcount != 1:
            raise RuntimeError("Password reset account update failed; token claim was rolled back.")
        conn.execute("UPDATE auth_sessions SET revoked_at=? WHERE user_id=? AND tenant_id=? AND revoked_at IS NULL",(now,user_id,tenant_id))
        return {"user_id":user_id,"tenant_id":tenant_id}


def delete_password_reset_token(token_hash: str) -> None:
    with connection() as conn:
        conn.execute("DELETE FROM password_reset_tokens WHERE token_hash=?", (token_hash,))
