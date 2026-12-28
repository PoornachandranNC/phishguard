# ── PhishGuard Backend — Dockerfile ─────────────────────────────────────────
# Multi-stage slim build: Python 3.11-slim base, Gunicorn production server.
# Models (random_forest.pkl, xgboost_model.json, feature_columns.json) are
# expected one level up at /app/models/ — copied in from the repo root.

FROM python:3.12-slim AS base

# System deps: libgomp is needed by XGBoost / LightGBM tree ops
RUN apt-get update && apt-get install -y --no-install-recommends \
        libgomp1 \
        curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ── Install Python dependencies ───────────────────────────────────────────────
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r requirements.txt \
 && pip install --no-cache-dir gunicorn

# ── Copy backend source ───────────────────────────────────────────────────────
COPY backend/app.py               ./app.py
COPY backend/auth.py              ./auth.py
COPY backend/enrichment.py        ./enrichment.py
COPY backend/fastapi_app.py       ./fastapi_app.py
COPY backend/telemetry.py         ./telemetry.py
COPY backend/trusted_domains.py   ./trusted_domains.py
COPY backend/feature_extractor.py ./feature_extractor.py
COPY backend/dom_extractor.py     ./dom_extractor.py
COPY backend/shap_explainer.py    ./shap_explainer.py

# ── Copy model artifacts from repo root ──────────────────────────────────────
COPY random_forest.pkl      ./random_forest.pkl
COPY xgboost_model.json     ./xgboost_model.json
COPY feature_columns.json   ./feature_columns.json

# ── Patch ROOT_DIR: models are now co-located with app.py (/app/) ─────────────
# app.py resolves ROOT_DIR as "../" relative to backend/ — inside Docker
# everything is flat under /app, so we set MODEL_DIR env var and patch app.py
# via environment variable (see entrypoint).
ENV MODEL_DIR=/app \
    PORT=5000 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MALLOC_ARENA_MAX=2 \
    OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1

# ── Health check ─────────────────────────────────────────────────────────────
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:${PORT}/health || exit 1

EXPOSE ${PORT}

# ── Run with Gunicorn (1 worker x 4 threads by default to fit 512MB free-tier RAM;
#    increase WEB_CONCURRENCY env var on larger instances) ─────────────────────
CMD ["sh", "-c", "gunicorn --workers ${WEB_CONCURRENCY:-1} --worker-class gthread --threads ${GUNICORN_THREADS:-4} --bind 0.0.0.0:${PORT} --timeout 120 --access-logfile - --error-logfile - app:app"]
