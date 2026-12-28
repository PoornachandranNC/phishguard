"""
app.py — PhishGuard Flask API (V3)
Serves /predict and /health endpoints.
Loads the RF–XGBoost soft-voting ensemble V3 (1:1 weights, threshold τ = 0.42).

Rate limiting (B1):
  - /predict   : 30 req/min per IP  (burst: 5/sec)
  - /health    : 60 req/min per IP
  - global     : 200 req/hour per IP
  Storage: in-memory (default). Set RATELIMIT_STORAGE_URI=redis://...

Caching (B2):
  - URL predictions cached for CACHE_TTL seconds (default 3600 = 1 hour)
  - Redis if REDIS_URL is set, else thread-safe in-memory LRU (max 1024 entries)
  - Cache key = SHA-256(normalized URL)
  - Response includes: cached=true/false, cache_age_s

SSRF Protection (S3):
  - Blocks private/loopback/link-local IP ranges in URL hostname
  - Blocks non-HTTP(S) schemes
  - Blocks raw IP literals (configurable)
  - Blocks hostnames resolving to private IPs
"""

import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import traceback
import uuid
from collections import OrderedDict
import numpy as np
import pandas as pd
import joblib
from flask import Flask, Response, g, jsonify, request
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(__file__))
import asyncio
from auth import (
    admin_auth_enabled,
    api_auth_enabled,
    issue_jwt_token,
    require_admin_auth,
    require_api_auth,
    _get_admin_key,
    _get_api_keys,
)
from enrichment import enrich_url_async, enrich_url_sync
from dom_extractor import sanitize_dom_features
from feature_extractor import extract_features
from shap_explainer import get_shap_explanation
from telemetry import MetricsTracker, log_event
from trusted_domains import is_trusted_domain

# ══════════════════════════════════════════════════════════════
#  S3 — SSRF PROTECTION
#  Validates user-supplied URLs before any internal processing.
#  Blocks private IPs, loopback, link-local, non-HTTP schemes,
#  and hostnames that resolve to restricted ranges.
# ══════════════════════════════════════════════════════════════

# Private / reserved network ranges (RFC 1918, RFC 5735, etc.)
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),        # loopback
    ipaddress.ip_network("169.254.0.0/16"),      # link-local
    ipaddress.ip_network("::1/128"),             # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),            # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),           # "this" network
    ipaddress.ip_network("100.64.0.0/10"),       # shared address space
    ipaddress.ip_network("192.0.2.0/24"),        # TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),     # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),      # TEST-NET-3
    ipaddress.ip_network("240.0.0.0/4"),         # reserved
]

_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "169.254.169.254"}
_ALLOWED_SCHEMES   = {"http", "https"}

# Env flag: set ALLOW_PRIVATE_IPS=1 to disable SSRF checks in dev (not recommended)
_SSRF_ENABLED = os.environ.get("ALLOW_PRIVATE_IPS", "0") != "1"


def _is_private_ip(ip_str: str) -> bool:
    """Return True if the IP string is in any private/reserved range."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


def validate_url_ssrf(url: str) -> tuple[bool, str]:
    """
    Validate a URL for SSRF risks.
    Returns (is_safe: bool, reason: str).
    - safe  → (True,  "")
    - risky → (False, human-readable reason)
    """
    if not _SSRF_ENABLED:
        return True, ""

    # 1. Early scheme rejection — block anything that isn't http(s) before parsing.
    #    This catches file://, ftp://, gopher://, etc. before urlparse can confuse them.
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+\-.]*):\/\/", url)
    if scheme_match:
        raw_scheme = scheme_match.group(1).lower()
        if raw_scheme not in _ALLOWED_SCHEMES:
            return False, f"Scheme '{raw_scheme}' is not allowed. Only http/https are permitted."
    else:
        # Bare domain with no scheme — prepend https:// for parsing
        url = "https://" + url

    try:
        parsed = urlparse(url)
    except Exception:
        return False, "Malformed URL."

    # 2. Scheme check
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        return False, f"Scheme '{parsed.scheme}' is not allowed. Only http/https are permitted."

    hostname = parsed.hostname or ""

    # 3. Blocked hostnames
    if hostname.lower() in _BLOCKED_HOSTNAMES:
        return False, f"Hostname '{hostname}' is blocked."

    # 4. Raw IP literal check
    try:
        addr = ipaddress.ip_address(hostname)
        if _is_private_ip(str(addr)):
            return False, f"IP address '{hostname}' is in a private/reserved range."
    except ValueError:
        pass  # Not a raw IP — proceed to DNS check

    # 5. DNS resolution check — block if resolved IP is private
    if hostname:
        try:
            resolved = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC,
                                          socket.SOCK_STREAM, 0, socket.AI_ADDRCONFIG)
            for family, _type, _proto, _canonname, sockaddr in resolved:
                ip_str = sockaddr[0]
                if _is_private_ip(ip_str):
                    return False, (
                        f"Hostname '{hostname}' resolves to a private IP ({ip_str}). "
                        "This request is blocked for security reasons."
                    )
        except socket.gaierror:
            pass  # DNS failure — not an SSRF risk, let feature extractor handle it

    return True, ""


# ══════════════════════════════════════════════════════════════
#  B2 — PREDICTION CACHE
#  Two-tier: Redis (production) → in-memory LRU (dev/fallback)
#  Cache key  = sha256(normalized_url)
#  TTL        = CACHE_TTL env var, default 3600s (1 hour)
#  Max entries (in-memory only) = 1024
# ══════════════════════════════════════════════════════════════

CACHE_TTL    = int(os.environ.get("CACHE_TTL", "3600"))
_CACHE_MAX   = 1024
_redis_client = None

# Try to connect to Redis; fall back silently to in-memory
_redis_url = os.environ.get("REDIS_URL", "")
if _redis_url:
    try:
        import redis as _redis_lib
        _redis_client = _redis_lib.from_url(_redis_url, decode_responses=True, socket_timeout=1)
        _redis_client.ping()
        print(f"[cache] Redis connected: {_redis_url}")
    except Exception as _re:
        print(f"[cache] Redis unavailable ({_re}), falling back to in-memory cache.")
        _redis_client = None
else:
    print(f"[cache] No REDIS_URL set — using in-memory LRU cache (max {_CACHE_MAX} entries, TTL {CACHE_TTL}s)")


class _LRUCache:
    """Thread-safe in-memory LRU cache with per-entry TTL."""
    def __init__(self, maxsize: int, ttl: int):
        self._maxsize = maxsize
        self._ttl     = ttl
        self._store   = OrderedDict()   # key → (value, expiry_ts)
        self._lock    = threading.Lock()

    def _make_key(self, url: str) -> str:
        return hashlib.sha256(url.lower().strip().encode()).hexdigest()

    def get(self, url: str):
        key = self._make_key(url)
        with self._lock:
            if key not in self._store:
                return None, 0
            value, expiry = self._store[key]
            if time.time() > expiry:
                del self._store[key]
                return None, 0
            self._store.move_to_end(key)   # mark as recently used
            age = int(self._ttl - (expiry - time.time()))
            return value, age

    def set(self, url: str, value: dict):
        key = self._make_key(url)
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (value, time.time() + self._ttl)
            if len(self._store) > self._maxsize:
                self._store.popitem(last=False)   # evict LRU

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._store)


_mem_cache = _LRUCache(maxsize=_CACHE_MAX, ttl=CACHE_TTL)


def _cache_key(url: str) -> str:
    return "phishguard:v5.0:" + hashlib.sha256(url.lower().strip().encode()).hexdigest()


def cache_get(url: str):
    """Return (result_dict, cache_age_seconds) or (None, 0)."""
    if _redis_client:
        try:
            raw = _redis_client.get(_cache_key(url))
            if raw:
                ttl_remaining = _redis_client.ttl(_cache_key(url))
                age = max(0, CACHE_TTL - ttl_remaining)
                return json.loads(raw), age
        except Exception as e:
            print(f"[cache] Redis GET error: {e}")
    return _mem_cache.get(url)


def cache_set(url: str, result: dict):
    """Store result dict in cache."""
    if _redis_client:
        try:
            _redis_client.setex(_cache_key(url), CACHE_TTL, json.dumps(result))
            return
        except Exception as e:
            print(f"[cache] Redis SET error: {e}")
    _mem_cache.set(url, result)

# ── App setup ─────────────────────────────────────────────────
app = Flask(__name__)

# CORS: reads ALLOWED_ORIGINS env var in production (comma-separated list).
# Falls back to localhost defaults for local dev.
# Also permits chrome-extension://* origins unless DISABLE_EXTENSION_CORS=1.
_raw_origins = os.environ.get(
    "ALLOWED_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5000,http://127.0.0.1:5000"
)
_allowed_origins: list = [o.strip() for o in _raw_origins.split(",") if o.strip()]
if os.environ.get("DISABLE_EXTENSION_CORS", "0") != "1":
    _allowed_origins.append(re.compile(r"^chrome-extension://.*"))
print(f"[startup] CORS origins: {[str(o) for o in _allowed_origins]}")
CORS(
    app,
    origins=_allowed_origins,
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)

_TELEMETRY_DIR = os.environ.get("MODEL_DIR", os.path.join(os.path.dirname(__file__), ".."))
metrics = MetricsTracker(log_dir=_TELEMETRY_DIR)


# ── B5 — Request Timing & Structured JSON Logging ─────────────
@app.before_request
def _start_request_timer():
    g._req_start = time.perf_counter()
    g._req_id = uuid.uuid4().hex[:8]


# ── S4 — Security Response Headers + B5 Metrics Hook ──────────
@app.after_request
def _add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if os.environ.get("FLASK_ENV") == "production" or request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/predict"):
        response.headers["Cache-Control"] = "no-store"

    start = getattr(g, "_req_start", None)
    duration_ms = round((time.perf_counter() - start) * 1000, 2) if start else 0.0
    req_id = getattr(g, "_req_id", "-")
    response.headers["X-Request-ID"] = req_id

    metrics.record_http_request(request.method, request.path, response.status_code, duration_ms)
    if not app.config.get("TESTING"):
        log_event(
            "http_request",
            request_id=req_id,
            method=request.method,
            path=request.path,
            status=response.status_code,
            duration_ms=duration_ms,
            ip=_get_real_ip(),
        )
    return response

CLASS_MAP = {0: "Legitimate", 1: "Phishing"}

# ── Rate Limiter setup (B1) ────────────────────────────────────
# Key function: use X-Forwarded-For when behind a proxy (Render/Nginx),
# fall back to direct remote address for local dev.
def _get_real_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return get_remote_address()

# Storage: in-memory by default; set RATELIMIT_STORAGE_URI=redis://host:6379
# in environment to use Redis for multi-worker/production deployments.
_storage_uri = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")

limiter = Limiter(
    key_func=_get_real_ip,
    app=app,
    storage_uri=_storage_uri,
    # Global fallback limit for all routes not decorated individually
    default_limits=["200 per hour", "60 per minute"],
    # Return JSON error (not HTML) on 429
    on_breach=None,
    headers_enabled=True,          # adds X-RateLimit-* headers to every response
    swallow_errors=False,
)

# Custom 429 handler — returns JSON instead of default HTML
@app.errorhandler(429)
def rate_limit_exceeded(e):
    retry_after = getattr(e, "retry_after", None)
    return jsonify({
        "error": "Rate limit exceeded. Please slow down.",
        "limit":       str(e.description),
        "retry_after_seconds": int(retry_after) if retry_after else None,
        "hint": "The /predict endpoint allows 30 requests/minute per IP.",
    }), 429

print(f"[startup] Rate limiter active — storage: {_storage_uri}")

# ── V5 configuration ──────────────────────────────────────────
THRESHOLD = 0.40   # optimal decision threshold (tau = 0.40, V5 56-feature M2+M3+M4 evaluation)

# Load feature column order from v3 spec
# MODEL_DIR env var allows Docker to override the model location.
# Local dev: models are one level up from backend/ (../). Docker: same dir as app.py (/app/).
ROOT_DIR = os.environ.get("MODEL_DIR", os.path.join(os.path.dirname(__file__), ".."))
_feat_col_path = os.path.join(ROOT_DIR, "feature_columns.json")
with open(_feat_col_path, "r") as _f:
    FEATURE_COLUMNS = json.load(_f)

print(f"[startup] Feature columns loaded: {len(FEATURE_COLUMNS)} features")

# ── Soft Voting Ensemble Class ─────────────────────────────────
class SoftVotingEnsemble:
    """
    Soft-voting ensemble combining Random Forest and XGBoost with equal weights (1:1).
    Decision threshold τ = 0.42 applied at predict time.
    """
    def __init__(self, rf, xgb, weights=(1, 1), threshold=0.42):
        self.rf = rf
        self.xgb = xgb
        self.weights = weights
        self.threshold = threshold
        self.named_estimators_ = {"rf": rf, "xgb": xgb}
        self.estimators_ = [rf, xgb]
        self.classes_ = np.array([0, 1])

    def predict_proba(self, X):
        p_rf = self.rf.predict_proba(X)
        p_xgb = self.xgb.predict_proba(X)
        w_rf, w_xgb = self.weights
        return (w_rf * p_rf + w_xgb * p_xgb) / (w_rf + w_xgb)

    def predict(self, X):
        proba = self.predict_proba(X)
        return (proba[:, 1] >= self.threshold).astype(int)


# ── Model loading ─────────────────────────────────────────────
def _load_v5_model():
    """
    Load V5 RF + XGBoost ensemble (56 features: 36 lexical + 12 M3/M4 + 8 M2 DOM) from root directory.
    """
    p_rf  = os.path.join(ROOT_DIR, "random_forest.pkl")
    p_xgb = os.path.join(ROOT_DIR, "xgboost_model.json")

    if not os.path.exists(p_rf):
        raise FileNotFoundError(f"RF model not found: {p_rf}")
    if not os.path.exists(p_xgb):
        raise FileNotFoundError(f"XGBoost model not found: {p_xgb}")

    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        rf = joblib.load(p_rf)
    rf.n_jobs = 1  # Single-row inference is faster and avoids joblib overhead/warnings

    from xgboost import XGBClassifier
    xgb = XGBClassifier()
    xgb.load_model(p_xgb)

    ensemble = SoftVotingEnsemble(rf, xgb, weights=(1, 1), threshold=THRESHOLD)
    return ensemble, f"V5 RF-XGBoost Soft-Voting Ensemble (tau={THRESHOLD}, 56 M2+M3+M4 features)"


print("[startup] Loading V5 ensemble model ...")
model = None
model_source = "none"
try:
    model, model_source = _load_v5_model()
    print(f"[startup] Loaded  : {model_source}")
    print(f"[startup] Type    : {type(model).__name__}")
    print(f"[startup] Classes : {model.classes_}")
    print(f"[startup] Features: {len(FEATURE_COLUMNS)}")
    print(f"[startup] Threshold: tau = {THRESHOLD}")
except Exception as exc:
    print(f"[startup] FATAL: {exc}")
    traceback.print_exc()


# ── Routes ────────────────────────────────────────────────────
@app.route("/", methods=["GET"])
@limiter.exempt
def index():
    return jsonify({
        "service": "PhishGuard API",
        "status": "ok" if model is not None else "model_not_loaded",
        "version": "v5",
        "endpoints": {
            "health": "GET /health",
            "predict": "POST /predict",
            "batch": "POST /predict/batch",
            "feedback": "POST /feedback",
            "analytics": "GET /analytics/summary",
            "threat_feed": "GET /analytics/threat-feed",
            "feedback_export": "GET /analytics/feedback",
            "metrics": "GET /metrics",
        },
    }), 200


@app.route("/health", methods=["GET"])
@limiter.limit("60 per minute")
def health():
    return jsonify({
        "status":             "ok" if model is not None else "model_not_loaded",
        "model":              model_source,
        "features":           len(FEATURE_COLUMNS),
        "threshold":          THRESHOLD,
        "version":            "v5",
        "cache_backend":      "redis" if _redis_client else "memory",
        "cache_size":         _mem_cache.size if not _redis_client else "n/a",
        "cache_ttl_s":        CACHE_TTL,
        "ssrf_enabled":       _SSRF_ENABLED,
        "auth_enabled":       api_auth_enabled(),
        "admin_auth_enabled": admin_auth_enabled(),
    }), 200


@app.route("/auth/token", methods=["POST"])
@limiter.limit("20 per minute")
def exchange_token():
    """
    B7: Exchange a valid API key for a short-lived HS256 JWT token.
    Body: { "api_key": "...", "subject": "chrome-extension" }
    """
    data = request.get_json(silent=True) or {}
    key = (data.get("api_key") or "").strip()
    subject = (data.get("subject") or "client").strip()[:64]

    admin_key = _get_admin_key()
    api_keys = _get_api_keys()

    role = None
    if admin_key and key == admin_key:
        role = "admin"
    elif key and (key in api_keys or not api_keys):
        role = "extension"

    if not role:
        return jsonify({"error": "Invalid API key."}), 401

    ttl = int(os.environ.get("JWT_TTL_SECONDS", "3600"))
    token = issue_jwt_token(subject=subject, role=role, ttl_seconds=ttl)
    return jsonify({
        "access_token": token,
        "token_type":   "Bearer",
        "role":         role,
        "expires_in":   ttl,
    }), 200


def _prepare_url_scan(url: str, skip_cache: bool = False):
    """Validate input + SSRF + check cache. Returns (normalized_url, cached_hit, error_tuple)."""
    if model is None:
        return None, None, ({"error": "Model not loaded. Check server logs."}, 500)

    url = url.strip()
    if not url or len(url) < 3:
        return None, None, ({"error": "Please enter a valid URL or domain name."}, 400)
    if len(url) > 2048:
        return None, None, ({"error": "URL exceeds maximum length of 2048 characters."}, 400)

    is_safe, ssrf_reason = validate_url_ssrf(url)
    if not is_safe:
        metrics.record_ssrf_block()
        return None, None, (
            {"error": "URL rejected for security reasons.", "reason": ssrf_reason},
            400,
        )

    if not skip_cache:
        cached_result, cache_age = cache_get(url)
        if cached_result is not None:
            hit = dict(cached_result)
            hit["cached"] = True
            hit["cache_age_s"] = cache_age
            metrics.record_scan(hit, cached=True)
            print(f"[cache] HIT  → {url[:80]} (age={cache_age}s)")
            return url, hit, None

    return url, None, None


def _run_ml_pipeline(
    url: str,
    network_features: dict | None = None,
    dom_features: dict | None = None,
):
    """Run synchronous 56-feature extraction, ensemble inference, and SHAP explanation."""
    t_start = time.perf_counter()
    try:
        X_raw = extract_features(
            url,
            network_features=network_features,
            dom_features=dom_features,
        )
    except ValueError as exc:
        metrics.record_error()
        return None, ({"error": f"Feature extraction failed: {exc}"}, 422)
    except Exception as exc:
        metrics.record_error()
        traceback.print_exc()
        return None, ({"error": f"Unexpected extraction error: {exc}"}, 500)

    try:
        X = X_raw[FEATURE_COLUMNS]
    except KeyError as exc:
        metrics.record_error()
        return None, ({"error": f"Feature column mismatch: {exc}"}, 500)

    try:
        probabilities = model.predict_proba(X)[0]
        legit_prob = float(probabilities[0])
        phish_prob = float(probabilities[1])
        prediction_class = int(phish_prob >= THRESHOLD)
        confidence = round(max(legit_prob, phish_prob) * 100, 2)
        label = CLASS_MAP[prediction_class]
    except Exception as exc:
        metrics.record_error()
        traceback.print_exc()
        return None, ({"error": f"Prediction failed: {exc}"}, 500)

    inference_ms = round((time.perf_counter() - t_start) * 1000, 2)

    try:
        reasons = get_shap_explanation(model, X, top_n=10)
    except Exception as exc:
        print(f"[SHAP] Non-fatal: {exc}")
        reasons = []

    raw_lower = url.lower()
    is_explicit_http = raw_lower.startswith("http://")

    if prediction_class == 1:
        if is_explicit_http:
            protocol_security = "HTTP (Unencrypted Threat)"
            protocol_status = "danger"
            security_advisory = "Phishing threat detected on an unencrypted connection. Do not visit or enter information."
        else:
            protocol_security = "HTTPS (Encrypted Threat)"
            protocol_status = "danger"
            security_advisory = "Phishing threat detected. The attacker is using an SSL certificate to appear legitimate."
    else:
        if is_explicit_http:
            protocol_security = "HTTP (Insecure Transport)"
            protocol_status = "insecure"
            security_advisory = "This domain has a safe, legitimate structure, but uses unencrypted HTTP. Avoid submitting passwords or credit card numbers."
        else:
            protocol_security = "HTTPS (Secure Connection)"
            protocol_status = "secure"
            security_advisory = "Connection uses secure transport encryption."

    return {
        "url": url,
        "prediction": label,
        "prediction_class": prediction_class,
        "phishing_probability": round(phish_prob, 6),
        "legitimate_probability": round(legit_prob, 6),
        "confidence": confidence,
        "threshold": THRESHOLD,
        "inference_ms": inference_ms,
        "protocol_security": protocol_security,
        "protocol_status": protocol_status,
        "security_advisory": security_advisory,
        "reasons": [
            {
                "feature": str(r["feature"]),
                "shap_value": float(r["shap_value"]),
                "impact": str(r["impact"]),
            }
            for r in reasons
        ],
        "feature_values": {str(k): float(v) for k, v in X.iloc[0].to_dict().items()},
        "model_source": model_source,
        "version": "v5",
        "cached": False,
        "cache_age_s": 0,
    }, None


def _finalize_prediction(url: str, response: dict, threat_intel: dict | None) -> dict:
    if threat_intel is not None:
        response["threat_intel"] = threat_intel

    external_flagged = bool((threat_intel or {}).get("external_threat_flagged"))
    trusted_ok, matched_domain = is_trusted_domain(url)

    if trusted_ok and not external_flagged:
        response["trusted_domain"] = matched_domain
        if response["prediction_class"] == 1:
            response["raw_model_phishing_probability"] = response["phishing_probability"]
            response["prediction"] = CLASS_MAP[0]
            response["prediction_class"] = 0
            response["phishing_probability"] = 0.05
            response["legitimate_probability"] = 0.95
            response["confidence"] = 95.0
            response["protocol_security"] = "HTTPS (Secure Connection)"
            response["protocol_status"] = "secure"
            response["security_advisory"] = (
                f"Verified high-reputation domain ({matched_domain}) over secure HTTPS."
            )
            response["reasons"] = [
                {
                    "feature": "Trusted_Domain_Reputation",
                    "shap_value": -2.5,
                    "impact": "legitimate",
                }
            ] + response.get("reasons", [])[:9]

    cache_set(url, response)
    metrics.record_scan(response, cached=False)
    print(f"[cache] MISS → {url[:80]} (stored, TTL={CACHE_TTL}s)")
    return response


def _analyze_single_url(
    url: str,
    include_enrichment: bool = True,
    supplied_dom_features: dict | None = None,
):
    """Sync analysis path used by Flask routes (M2 DOM + M3/M4 feed directly into ML)."""
    has_ext_dom = isinstance(supplied_dom_features, dict) and len(supplied_dom_features) > 0
    norm_url, hit, err = _prepare_url_scan(url, skip_cache=has_ext_dom)
    if err:
        return err
    if hit is not None:
        return hit, 200

    threat_intel = (
        enrich_url_sync(norm_url, fetch_dom=True, supplied_dom_features=supplied_dom_features)
        if include_enrichment
        else None
    )
    net_features = (threat_intel or {}).get("m3_m4_features")
    dom_features = (
        threat_intel.get("dom_features")
        if threat_intel is not None
        else (sanitize_dom_features(supplied_dom_features) if has_ext_dom else None)
    )
    response, ml_err = _run_ml_pipeline(
        norm_url,
        network_features=net_features,
        dom_features=dom_features,
    )
    if ml_err:
        return ml_err

    return _finalize_prediction(norm_url, response, threat_intel), 200


async def analyze_single_url_async(
    url: str,
    include_enrichment: bool = True,
    supplied_dom_features: dict | None = None,
):
    """Async analysis path used by FastAPI routes (M2 DOM + M3/M4 feed directly into ML)."""
    has_ext_dom = isinstance(supplied_dom_features, dict) and len(supplied_dom_features) > 0
    norm_url, hit, err = _prepare_url_scan(url, skip_cache=has_ext_dom)
    if err:
        return err
    if hit is not None:
        return hit, 200

    threat_intel = (
        (await enrich_url_async(norm_url, fetch_dom=True, supplied_dom_features=supplied_dom_features))
        if include_enrichment
        else None
    )
    net_features = (threat_intel or {}).get("m3_m4_features")
    dom_features = (
        threat_intel.get("dom_features")
        if threat_intel is not None
        else (sanitize_dom_features(supplied_dom_features) if has_ext_dom else None)
    )
    response, ml_err = await asyncio.to_thread(_run_ml_pipeline, norm_url, net_features, dom_features)
    if ml_err:
        return ml_err

    return _finalize_prediction(norm_url, response, threat_intel), 200


@app.route("/predict", methods=["POST"])
@require_api_auth
@limiter.limit("5 per second")        # burst guard
@limiter.limit("30 per minute")       # sustained limit
@limiter.limit("500 per day")         # daily cap per IP
def predict():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Request body must be JSON with a 'url' key."}), 400

    url = data.get("url", "")
    if not isinstance(url, str):
        return jsonify({"error": "'url' must be a string."}), 400

    dom_features = data.get("dom_features")
    if dom_features is not None and not isinstance(dom_features, dict):
        return jsonify({"error": "'dom_features' must be a JSON object when provided."}), 400

    try:
        include_enrichment = bool(data.get("enrich", True))
        payload, status = _analyze_single_url(
            url,
            include_enrichment=include_enrichment,
            supplied_dom_features=dom_features,
        )
        return jsonify(payload), status
    except Exception as exc:
        traceback.print_exc()
        return jsonify({"error": f"Response serialization failed: {exc}"}), 500


@app.route("/predict/batch", methods=["POST"])
@require_api_auth
@limiter.limit("10 per minute")
def predict_batch():
    """
    B4: Batch URL prediction endpoint.
    Body: { "urls": ["https://...", ...] } (1 to 20 URLs).
    """
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Request body must be JSON with a 'urls' array."}), 400

    urls = data.get("urls")
    if not isinstance(urls, list) or len(urls) == 0:
        return jsonify({"error": "'urls' must be a non-empty list of URL strings."}), 400
    if len(urls) > 20:
        return jsonify({"error": "Batch size cannot exceed 20 URLs per request."}), 400

    results = []
    phishing_count = 0
    error_count = 0

    enrich_batch = bool(data.get("enrich", False))
    for item in urls:
        if not isinstance(item, str):
            error_count += 1
            results.append({"url": str(item), "ok": False, "status": 400, "error": "URL must be a string."})
            continue
        payload, status = _analyze_single_url(item, include_enrichment=enrich_batch)
        if status == 200:
            if payload.get("prediction_class") == 1:
                phishing_count += 1
            results.append({"url": item.strip(), "ok": True, "status": 200, "result": payload})
        else:
            error_count += 1
            results.append({"url": item.strip(), "ok": False, "status": status, **payload})

    return jsonify({
        "count":          len(results),
        "phishing_count": phishing_count,
        "error_count":    error_count,
        "results":        results,
    }), 200



# ── /rate-status — show caller's current rate-limit counters ──────────────────
@app.route("/rate-status", methods=["GET"])
@limiter.exempt   # don't count status checks against the limit
def rate_status():
    """
    Returns the caller's current rate-limit window info.
    Useful for the Chrome extension to show a warning before hitting 429.
    """
    client_ip = _get_real_ip()
    return jsonify({
        "ip": client_ip,
        "limits": {
            "predict_burst":      "5 per second",
            "predict_per_minute": "30 per minute",
            "predict_per_day":    "500 per day",
            "global_per_hour":    "200 per hour",
        },
        "headers_guide": (
            "Check X-RateLimit-Remaining and X-RateLimit-Reset "
            "response headers on /predict calls."
        ),
    }), 200


# ── /feedback — collect FP/FN reports for model retraining (B6) ──────────────
@app.route("/feedback", methods=["POST"])
@require_api_auth
@limiter.limit("10 per minute")
def feedback():
    """
    Accepts user feedback on predictions (false positives / false negatives).
    Body: { "url": str, "reported_label": "Legitimate"|"Phishing",
            "model_prediction": str }
    Appends to feedback_log.jsonl for future retraining batches.
    """
    data             = request.get_json(silent=True) or {}
    url              = data.get("url", "").strip()
    reported_label   = data.get("reported_label", "").strip()
    model_prediction = data.get("model_prediction", "").strip()

    if not url or reported_label not in ("Legitimate", "Phishing"):
        return jsonify({
            "error": "Provide 'url' and 'reported_label' (Legitimate|Phishing)."
        }), 400

    entry = {
        "ts":               time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "url":              url,
        "reported_label":   reported_label,
        "model_prediction": model_prediction,
        "ip":               _get_real_ip(),
    }
    try:
        if os.environ.get("FEEDBACK_LOG_PATH"):
            metrics.record_feedback(entry, redis_client=_redis_client)
        else:
            prev_root = metrics._log_dir
            metrics.set_log_dir(ROOT_DIR)
            try:
                metrics.record_feedback(entry, redis_client=_redis_client)
            finally:
                metrics.set_log_dir(prev_root)
        print(f"[feedback] logged: {entry}")
    except Exception as exc:
        return jsonify({"error": f"Could not write feedback: {exc}"}), 500

    return jsonify({"ok": True, "message": "Thank you! Feedback recorded."}), 200


# ── B5: /metrics — Prometheus & JSON observability metrics ───────────────────
@app.route("/metrics", methods=["GET"])
@require_admin_auth
@limiter.exempt
def prometheus_metrics():
    fmt = request.args.get("format", "").lower()
    accept = request.headers.get("Accept", "").lower()
    if fmt == "json" or ("application/json" in accept and fmt != "prom"):
        return jsonify(metrics.metrics_snapshot()), 200
    return Response(metrics.to_prometheus(), status=200, mimetype="text/plain; version=0.0.4; charset=utf-8")


# ── A1 & A3: /analytics/summary — dashboard stats & time-series trends ───────
@app.route("/analytics/summary", methods=["GET"])
@require_admin_auth
@limiter.limit("30 per minute")
def analytics_summary():
    granularity = request.args.get("granularity", "hour").lower()
    if granularity not in ("hour", "day"):
        granularity = "hour"
    return jsonify(metrics.analytics_summary(granularity=granularity)), 200


# ── A2: /analytics/threat-feed — downloadable CSV/JSON threat feed ───────────
@app.route("/analytics/threat-feed", methods=["GET"])
@require_admin_auth
@limiter.limit("20 per minute")
def analytics_threat_feed():
    fmt = request.args.get("format", "json").lower()
    try:
        limit = max(1, min(500, int(request.args.get("limit", "100"))))
    except ValueError:
        limit = 100

    if fmt == "csv":
        csv_body = metrics.threat_feed(fmt="csv", limit=limit)
        return Response(
            csv_body,
            status=200,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="phishguard-threat-feed.csv"'},
        )
    return jsonify(metrics.threat_feed(fmt="json", limit=limit)), 200


# ── M6: /analytics/feedback — export feedback_log for retraining ─────────────
@app.route("/analytics/feedback", methods=["GET"])
@require_admin_auth
@limiter.limit("20 per minute")
def analytics_feedback_export():
    fmt = request.args.get("format", "json").lower()
    try:
        limit = max(1, min(5000, int(request.args.get("limit", "500"))))
    except ValueError:
        limit = 500

    prev_root = metrics._log_dir
    if not os.environ.get("FEEDBACK_LOG_PATH"):
        metrics.set_log_dir(ROOT_DIR)
    try:
        body = metrics.feedback_feed(fmt=fmt, limit=limit, redis_client=_redis_client)
    finally:
        metrics.set_log_dir(prev_root)

    if fmt == "csv":
        return Response(
            body,
            status=200,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="phishguard-feedback.csv"'},
        )
    if fmt == "jsonl":
        return Response(
            body,
            status=200,
            mimetype="application/x-ndjson; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="phishguard-feedback.jsonl"'},
        )
    return jsonify(body), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
