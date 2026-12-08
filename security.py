"""Application security middleware: session auth, CSRF, rate limits and headers."""
from __future__ import annotations
import os, secrets, time
from functools import wraps
from typing import Callable
from flask import abort, g, jsonify, redirect, request, session, url_for
import database
from distributed_services import configure_redis, allow_rate as distributed_allow_rate

SAFE_METHODS={"GET","HEAD","OPTIONS"}
PUBLIC_ENDPOINTS={"index","login_page","password_reset_page","auth_login","auth_me","auth_mfa_verify","auth_mfa_enroll_setup","auth_mfa_enroll_confirm","auth_password_reset_request","auth_password_reset_confirm","auth_sso_login","auth_sso_callback","health","ready","internal_metrics","static"}


def configure_security(app):
    env=os.getenv("APP_ENV","development").lower()
    production=env in {"prod","production"}
    configure_redis(required=production)
    secret=os.getenv("SECRET_KEY","").strip()
    if production and len(secret)<32:
        raise RuntimeError("Production requires SECRET_KEY with at least 32 random characters.")
    if not secret:
        secret=secrets.token_urlsafe(48)
        app.logger.warning("No SECRET_KEY set. A temporary key was generated; sessions will reset on restart.")
    app.secret_key=secret
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=production or os.getenv("COOKIE_SECURE","false").lower() in {"1","true","yes"},
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=int(os.getenv("SESSION_LIFETIME_MINUTES","30"))*60,
        MAX_CONTENT_LENGTH=int(os.getenv("MAX_BATCH_UPLOAD_MB","100"))*1024*1024,
        TRUSTED_HOSTS=[x.strip() for x in os.getenv("TRUSTED_HOSTS","").split(",") if x.strip()] or None,
    )

    @app.before_request
    def security_before_request():
        g.csp_nonce=secrets.token_urlsafe(18)
        g.current_user=None
        if session.get("user_id"):
            user=database.get_user(session["user_id"])
            now=int(time.time())
            token=session.get("auth_session_id","")
            idle_expiry=now+int(os.getenv("SESSION_LIFETIME_MINUTES","30"))*60
            absolute_expiry=int(session.get("absolute_expires_at") or (now+int(os.getenv("MAX_SESSION_HOURS","8"))*3600))
            if now >= absolute_expiry:
                database.revoke_auth_session(token)
                session.clear()
                valid=False
            else:
                next_expiry=min(idle_expiry,absolute_expiry)
                valid=bool(user and user.get("is_active") and token and session.get("csrf_token") and
                    database.validate_and_touch_auth_session(token,session.get("csrf_token",""),user["id"],user["tenant_id"],next_expiry))
            if not valid:
                session.clear()
            else:
                g.current_user=user
                session["expires_at"]=next_expiry
                session["absolute_expires_at"]=absolute_expiry
                session.permanent=True
        if "csrf_token" not in session:
            session["csrf_token"]=secrets.token_urlsafe(32)
        endpoint=request.endpoint or ""
        if endpoint not in PUBLIC_ENDPOINTS and g.current_user is None:
            if request.path=="/": return redirect(url_for("login_page"))
            return jsonify({"error":"Authentication required. Please sign in."}),401
        # Health probes and token-protected machine metrics are called over the
        # private container network. Public browser endpoints still require HTTPS.
        if production and not request.is_secure and endpoint not in {"health", "ready", "internal_metrics"}:
            return redirect(request.url.replace("http://", "https://", 1), code=308)
        if request.method not in SAFE_METHODS:
            supplied=request.headers.get("X-CSRF-Token","")
            expected=session.get("csrf_token","")
            if not supplied or not expected or not secrets.compare_digest(supplied,expected):
                return jsonify({"error":"CSRF validation failed. Refresh the page and try again."}),  CSRF_STATUS
        # Redis provides shared rate limits across production workers; SQLite is a development fallback.
        ip=request.remote_addr or "unknown"
        route=request.path
        if route in {"/api/auth/login"}:
            key=f"login:{ip}"; limit=10; window=300
        elif route.startswith("/api/auth/password/reset"):
            key=f"password-reset:{ip}"; limit=5; window=3600
        elif route.startswith("/api/auth/mfa/"):
            pending=session.get("pending_mfa_user_id") or session.get("pending_mfa_enroll_user_id") or ip
            key=f"mfa:{pending}"; limit=12; window=300
        elif route == "/api/auth/password/change":
            key=f"password-change:{g.current_user['id'] if g.current_user else ip}"; limit=5; window=900
        elif route.startswith("/api/upload"):
            key=f"upload:{g.current_user['id'] if g.current_user else ip}"; limit=12; window=3600
        elif route=="/api/query":
            key=f"query:{g.current_user['id'] if g.current_user else ip}"; limit=40; window=60
        else:
            key=f"general:{g.current_user['id'] if g.current_user else ip}"; limit=240; window=60
        if not distributed_allow_rate(key,limit,window):
            return jsonify({"error":"Rate limit exceeded. Please retry later."}),429

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options","nosniff")
        response.headers.setdefault("X-Frame-Options","DENY")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies","none")
        response.headers.setdefault("X-DNS-Prefetch-Control","off")
        response.headers.setdefault("Referrer-Policy","no-referrer")
        voice_default=False
        voice_allowed=os.getenv("ENABLE_BROWSER_VOICE",str(voice_default).lower()).lower() in {"1","true","yes","on"}
        microphone_policy="(self)" if voice_allowed else "()"
        response.headers.setdefault("Permissions-Policy",f"camera=(), geolocation=(), microphone={microphone_policy}, display-capture=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy","same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy","same-origin")
        nonce=getattr(g,"csp_nonce","")
        response.headers.setdefault("Content-Security-Policy",
            f"default-src 'self'; script-src 'self' 'nonce-{nonce}' https://unpkg.com; "
            f"style-src 'self' 'nonce-{nonce}'; style-src-attr 'unsafe-inline'; "
            "script-src-attr 'none'; img-src 'self' data: blob:; connect-src 'self'; "
            "font-src 'self' data:; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
        if request.path.startswith("/api/") or request.path in {"/", "/login"}:
            response.headers["Cache-Control"]="no-store, no-cache, must-revalidate, private"
            response.headers["Pragma"]="no-cache"
        if production:
            response.headers.setdefault("Strict-Transport-Security","max-age=31536000; includeSubDomains")
        return response


CSRF_STATUS=400


def current_user():
    return getattr(g,"current_user",None)


def roles_required(*roles: str) -> Callable:
    def decorate(fn):
        @wraps(fn)
        def wrapper(*args,**kwargs):
            user=current_user()
            if not user:return jsonify({"error":"Authentication required."}),401
            if user["role"] not in roles:return jsonify({"error":"You do not have permission to perform this action."}),403
            return fn(*args,**kwargs)
        return wrapper
    return decorate


def audit(action: str, resource_type: str | None = None, resource_id: str | None = None, details: dict | None = None):
    user=current_user()
    if not user:return
    database.audit_event(tenant_id=user["tenant_id"],user_id=user["id"],action=action,
        resource_type=resource_type,resource_id=resource_id,ip_address=request.remote_addr,
        user_agent=request.headers.get("User-Agent",""),details=details or {})
