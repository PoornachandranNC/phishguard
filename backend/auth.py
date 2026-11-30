"""
auth.py — B7 API Key & HS256 JWT Token Authentication for PhishGuard.

Behavior:
  - Set API_KEYS="key1,key2" in environment to require auth on /predict,
    /predict/batch, and /feedback.
  - Set ADMIN_API_KEY="admin_secret" to require admin auth on /analytics/*
    and /metrics.
  - When API_KEYS is unset/empty, API routes stay open (local dev friendly).
  - Supports both:
      X-API-Key: <key>
      Authorization: Bearer <api_key_or_HS256_jwt>
"""

import base64
from functools import wraps
import hashlib
import hmac
import json
import os
import secrets
import time
from flask import jsonify, request


_EPHEMERAL_SECRET = secrets.token_hex(32)


def _get_api_keys() -> set[str]:
    raw = os.environ.get("API_KEYS", "")
    return {k.strip() for k in raw.split(",") if k.strip()}


def _get_admin_key() -> str:
    return os.environ.get("ADMIN_API_KEY", "").strip()


def _get_jwt_secret() -> str:
    return os.environ.get("JWT_SECRET", "").strip() or _EPHEMERAL_SECRET


def api_auth_enabled() -> bool:
    return len(_get_api_keys()) > 0


def admin_auth_enabled() -> bool:
    return bool(_get_admin_key())


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def issue_jwt_token(subject: str, role: str = "extension", ttl_seconds: int = 3600) -> str:
    """Create a signed HS256 JWT using Python stdlib hmac."""
    now = int(time.time())
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url_encode(
        json.dumps(
            {"sub": subject, "role": role, "iat": now, "exp": now + ttl_seconds},
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(_get_jwt_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def verify_jwt_token(token: str) -> dict | None:
    """Verify HS256 JWT signature and expiry; returns payload dict or None."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(_get_jwt_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(_b64url_decode(sig_b64), expected_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if payload.get("exp", 0) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def _extract_credentials() -> tuple[str | None, str | None]:
    """Return (raw_api_key, bearer_token) from headers."""
    api_key = request.headers.get("X-API-Key", "").strip() or None
    auth_header = request.headers.get("Authorization", "").strip()
    bearer = None
    if auth_header.lower().startswith("bearer "):
        bearer = auth_header[7:].strip() or None
    return api_key, bearer


def _is_valid_api_credential(api_key: str | None, bearer: str | None) -> bool:
    keys = _get_api_keys()
    admin_key = _get_admin_key()
    allowed = set(keys)
    if admin_key:
        allowed.add(admin_key)

    if api_key and any(hmac.compare_digest(api_key, k) for k in allowed):
        return True
    if bearer:
        if any(hmac.compare_digest(bearer, k) for k in allowed):
            return True
        if verify_jwt_token(bearer) is not None:
            return True
    return False


def _is_valid_admin_credential(api_key: str | None, bearer: str | None) -> bool:
    admin_key = _get_admin_key()
    if not admin_key:
        return True
    if api_key and hmac.compare_digest(api_key, admin_key):
        return True
    if bearer:
        if hmac.compare_digest(bearer, admin_key):
            return True
        claims = verify_jwt_token(bearer)
        if claims and claims.get("role") == "admin":
            return True
    return False


def require_api_auth(fn):
    """Protect standard API routes when API_KEYS is configured."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not api_auth_enabled():
            return fn(*args, **kwargs)
        api_key, bearer = _extract_credentials()
        if not _is_valid_api_credential(api_key, bearer):
            return jsonify({
                "error": "Unauthorized. Provide a valid X-API-Key or Bearer token."
            }), 401
        return fn(*args, **kwargs)
    return wrapper


def require_admin_auth(fn):
    """Protect admin/analytics routes when ADMIN_API_KEY is configured."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not admin_auth_enabled():
            return fn(*args, **kwargs)
        api_key, bearer = _extract_credentials()
        if not _is_valid_admin_credential(api_key, bearer):
            return jsonify({
                "error": "Forbidden. Valid admin API key or admin token required."
            }), 403
        return fn(*args, **kwargs)
    return wrapper
