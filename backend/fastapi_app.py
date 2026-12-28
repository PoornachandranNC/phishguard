"""
fastapi_app.py — B8 FastAPI ASGI Application for PhishGuard (with Swagger /docs & ReDoc /redoc).

Run with:
  uvicorn fastapi_app:app --host 0.0.0.0 --port 8000
"""

import asyncio
import json
import os
import sys
import time
import uuid
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

sys.path.insert(0, os.path.dirname(__file__))
import app as pg_core  # noqa: E402
from auth import (  # noqa: E402
    _get_admin_key,
    _get_api_keys,
    _is_valid_admin_credential,
    _is_valid_api_credential,
    admin_auth_enabled,
    api_auth_enabled,
    issue_jwt_token,
)


app = FastAPI(
    title="PhishGuard API",
    description="Async FastAPI backend for real-time phishing URL detection, M2 DOM + M3/M4 WHOIS/DNS/TLS ML features, SHAP explainability, and analytics.",
    version="5.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[str(o) for o in pg_core._allowed_origins if isinstance(o, str)],
    allow_origin_regex=r"^chrome-extension://.*",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)


# ── Middleware: Security Headers (S4) & Request Telemetry (B5) ────────────────
@app.middleware("http")
async def security_and_telemetry_middleware(request: Request, call_next):
    req_start = time.perf_counter()
    req_id = uuid.uuid4().hex[:8]
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-Request-ID"] = req_id
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    if request.url.path.startswith("/predict"):
        response.headers["Cache-Control"] = "no-store"

    duration_ms = round((time.perf_counter() - req_start) * 1000, 2)
    pg_core.metrics.record_http_request(request.method, request.url.path, response.status_code, duration_ms)
    return response


# ── Auth Dependencies (B7) ────────────────────────────────────────────────────
def _parse_bearer(authorization: Optional[str]) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip() or None
    return None


async def verify_api_access(
    x_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    if not api_auth_enabled():
        return
    bearer = _parse_bearer(authorization)
    if not _is_valid_api_credential(x_api_key, bearer):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized. Provide a valid X-API-Key or Bearer token.",
        )


async def verify_admin_access(
    x_api_key: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
):
    if not admin_auth_enabled():
        return
    bearer = _parse_bearer(authorization)
    if not _is_valid_admin_credential(x_api_key, bearer):
        raise HTTPException(
            status_code=403,
            detail="Forbidden. Valid admin API key or admin token required.",
        )


# ── Pydantic Models ───────────────────────────────────────────────────────────
class PredictRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048, examples=["https://www.google.com"])
    enrich: bool = Field(default=True, description="Run async DNS/TLS/DOM + S1/S2 threat intel checks")
    dom_features: Optional[dict[str, float]] = Field(default=None, description="Optional client-side M2 DOM structural counts")


class BatchPredictRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=20)
    enrich: bool = Field(default=False, description="Skip live external APIs on batch by default for speed")


class TokenRequest(BaseModel):
    api_key: str
    subject: str = "client"


class FeedbackRequest(BaseModel):
    url: str
    reported_label: Literal["Legitimate", "Phishing"]
    model_prediction: str = ""


# ── Routes ────────────────────────────────────────────────────────────────────
@app.get("/", tags=["System"])
async def index():
    return {
        "service": "PhishGuard API",
        "engine": "fastapi-asgi",
        "status": "ok" if pg_core.model is not None else "model_not_loaded",
        "version": "v5",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health", tags=["System"])
async def health():
    return {
        "status": "ok" if pg_core.model is not None else "model_not_loaded",
        "engine": "fastapi-asgi",
        "model": pg_core.model_source,
        "features": len(pg_core.FEATURE_COLUMNS),
        "threshold": pg_core.THRESHOLD,
        "version": "v5",
        "cache_backend": "redis" if pg_core._redis_client else "memory",
        "ssrf_enabled": pg_core._SSRF_ENABLED,
        "auth_enabled": api_auth_enabled(),
        "admin_auth_enabled": admin_auth_enabled(),
    }


@app.post("/auth/token", tags=["Auth"])
async def exchange_token(body: TokenRequest):
    key = body.api_key.strip()
    admin_key = _get_admin_key()
    api_keys = _get_api_keys()

    role = None
    if admin_key and key == admin_key:
        role = "admin"
    elif key and (key in api_keys or not api_keys):
        role = "extension"

    if not role:
        raise HTTPException(status_code=401, detail="Invalid API key.")

    ttl = int(os.environ.get("JWT_TTL_SECONDS", "3600"))
    return {
        "access_token": issue_jwt_token(subject=body.subject[:64], role=role, ttl_seconds=ttl),
        "token_type": "Bearer",
        "role": role,
        "expires_in": ttl,
    }


@app.post("/predict", tags=["Prediction"], dependencies=[Depends(verify_api_access)])
async def predict(body: PredictRequest):
    payload, status = await pg_core.analyze_single_url_async(
        body.url,
        include_enrichment=body.enrich,
        supplied_dom_features=body.dom_features,
    )
    return JSONResponse(content=payload, status_code=status)


@app.post("/predict/batch", tags=["Prediction"], dependencies=[Depends(verify_api_access)])
async def predict_batch(body: BatchPredictRequest):
    tasks = [pg_core.analyze_single_url_async(u, include_enrichment=body.enrich) for u in body.urls]
    outcomes = await asyncio.gather(*tasks)

    results = []
    phishing_count = 0
    error_count = 0
    for url_str, (payload, status) in zip(body.urls, outcomes):
        if status == 200:
            if payload.get("prediction_class") == 1:
                phishing_count += 1
            results.append({"url": url_str.strip(), "ok": True, "status": 200, "result": payload})
        else:
            error_count += 1
            results.append({"url": url_str.strip(), "ok": False, "status": status, **payload})

    return {
        "count": len(results),
        "phishing_count": phishing_count,
        "error_count": error_count,
        "results": results,
    }


@app.get("/rate-status", tags=["System"])
async def rate_status(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    return {
        "ip": client_ip,
        "engine": "fastapi-asgi",
        "docs": "/docs",
    }


@app.post("/feedback", tags=["Feedback"], dependencies=[Depends(verify_api_access)])
async def submit_feedback(body: FeedbackRequest, request: Request):
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "url": body.url.strip(),
        "reported_label": body.reported_label,
        "model_prediction": body.model_prediction.strip(),
        "ip": request.client.host if request.client else "unknown",
    }
    pg_core.metrics.record_feedback(entry, redis_client=pg_core._redis_client)
    return {"ok": True, "message": "Thank you! Feedback recorded."}


@app.get("/metrics", tags=["Observability"], dependencies=[Depends(verify_admin_access)])
async def get_metrics(format: str = Query(default="prom")):
    if format.lower() == "json":
        return pg_core.metrics.metrics_snapshot()
    return PlainTextResponse(pg_core.metrics.to_prometheus(), media_type="text/plain; version=0.0.4")


@app.get("/analytics/summary", tags=["Analytics"], dependencies=[Depends(verify_admin_access)])
async def analytics_summary(granularity: Literal["hour", "day"] = Query(default="hour")):
    return pg_core.metrics.analytics_summary(granularity=granularity)


@app.get("/analytics/threat-feed", tags=["Analytics"], dependencies=[Depends(verify_admin_access)])
async def analytics_threat_feed(
    format: Literal["json", "csv"] = Query(default="json"),
    limit: int = Query(default=100, ge=1, le=500),
):
    if format == "csv":
        return Response(
            content=pg_core.metrics.threat_feed(fmt="csv", limit=limit),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="phishguard-threat-feed.csv"'},
        )
    return pg_core.metrics.threat_feed(fmt="json", limit=limit)


@app.get("/analytics/feedback", tags=["Analytics"], dependencies=[Depends(verify_admin_access)])
async def analytics_feedback_export(
    format: Literal["json", "jsonl", "csv"] = Query(default="json"),
    limit: int = Query(default=500, ge=1, le=5000),
):
    body = pg_core.metrics.feedback_feed(
        fmt=format,
        limit=limit,
        redis_client=pg_core._redis_client,
    )
    if format == "csv":
        return Response(
            content=body,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="phishguard-feedback.csv"'},
        )
    if format == "jsonl":
        return Response(
            content=body,
            media_type="application/x-ndjson",
            headers={"Content-Disposition": 'attachment; filename="phishguard-feedback.jsonl"'},
        )
    return body
