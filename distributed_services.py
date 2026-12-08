"""Shared infrastructure adapters: Redis rate limiting and dependency health."""
from __future__ import annotations
import os, time, hashlib, hmac, secrets
from typing import Any

_redis = None
_redis_error = None


def configure_redis(required: bool = False):
    global _redis, _redis_error
    url = os.getenv("REDIS_URL", "").strip()
    if not url:
        if required:
            raise RuntimeError("Production requires REDIS_URL for distributed rate limiting and shared infrastructure.")
        _redis = None
        return None
    try:
        import redis
        client = redis.Redis.from_url(url, decode_responses=True, socket_connect_timeout=3, socket_timeout=3,
                                     health_check_interval=30, retry_on_timeout=True)
        client.ping()
        _redis, _redis_error = client, None
        return client
    except Exception as exc:
        _redis_error = str(exc)
        if required:
            raise RuntimeError("Redis is required but unavailable; refusing production startup.") from exc
        _redis = None
        return None


def redis_client():
    return _redis


def allow_rate(bucket_key: str, limit: int, window_seconds: int) -> bool:
    """Atomic fixed-window rate limit. SQLite fallback is development-only."""
    if _redis is None:
        if os.getenv("APP_ENV", "development").lower() in {"prod", "production"}:
            raise RuntimeError("Redis rate limiter is not configured in production.")
        import database
        return database.allow_rate(bucket_key, limit, window_seconds)
    secret = (os.getenv("IDENTIFIER_HASH_KEY") or os.getenv("SECRET_KEY") or "development-only").encode("utf-8")
    digest = hmac.new(secret, bucket_key.encode("utf-8"), hashlib.sha256).hexdigest()
    key = f"docusense:rate:{digest}"
    now_ms = int(time.time() * 1000)
    member = f"{now_ms}:{secrets.token_hex(8)}"
    # Sliding-window log, atomic across workers. Redis retains one window only.
    script = (
        "redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1]); "
        "local n=redis.call('ZCARD', KEYS[1]); "
        "if n >= tonumber(ARGV[2]) then return 0 end; "
        "redis.call('ZADD', KEYS[1], ARGV[3], ARGV[4]); "
        "redis.call('PEXPIRE', KEYS[1], ARGV[5]); return 1"
    )
    try:
        cutoff = now_ms - max(1, int(window_seconds)) * 1000
        allowed = int(_redis.eval(script, 1, key, cutoff, int(limit), now_ms, member, (int(window_seconds)+2)*1000))
        return allowed == 1
    except Exception:
        # Fail closed if the shared limiter fails; production must not bypass it.
        if os.getenv("APP_ENV", "development").lower() in {"prod", "production"}:
            return False
        raise


def health() -> dict[str, Any]:
    if _redis is None:
        return {"redis": "not_configured" if not os.getenv("REDIS_URL") else "unavailable",
                "error": _redis_error}
    try:
        _redis.ping()
        return {"redis": "ok"}
    except Exception as exc:
        return {"redis": "unavailable", "error": str(exc)}
