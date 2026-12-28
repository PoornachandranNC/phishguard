# ── PhishGuard Root Dockerfile (Hugging Face Spaces Docker SDK) ───────────────
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        libgomp1 \
        curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 user

WORKDIR /home/user/app

COPY --chown=user backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r requirements.txt

COPY --chown=user backend/app.py               ./app.py
COPY --chown=user backend/auth.py              ./auth.py
COPY --chown=user backend/enrichment.py        ./enrichment.py
COPY --chown=user backend/fastapi_app.py       ./fastapi_app.py
COPY --chown=user backend/telemetry.py         ./telemetry.py
COPY --chown=user backend/trusted_domains.py   ./trusted_domains.py
COPY --chown=user backend/feature_extractor.py ./feature_extractor.py
COPY --chown=user backend/dom_extractor.py     ./dom_extractor.py
COPY --chown=user backend/shap_explainer.py    ./shap_explainer.py

COPY --chown=user random_forest.pkl      ./random_forest.pkl
COPY --chown=user xgboost_model.json     ./xgboost_model.json
COPY --chown=user feature_columns.json   ./feature_columns.json

RUN chown -R user:user /home/user/app

USER user

ENV HOME=/home/user \
    PATH=/home/user/.local/bin:$PATH \
    MODEL_DIR=/home/user/app \
    PORT=7860 \
    FLASK_ENV=production \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TLDEXTRACT_CACHE=/tmp/tldextract_cache \
    SCAN_LOG_PATH=/tmp/phishguard_scan_events.jsonl \
    FEEDBACK_LOG_PATH=/tmp/phishguard_feedback_log.jsonl \
    MALLOC_ARENA_MAX=2 \
    OMP_NUM_THREADS=1 \
    OPENBLAS_NUM_THREADS=1

EXPOSE 7860

CMD ["sh", "-c", "gunicorn --workers ${WEB_CONCURRENCY:-1} --worker-class gthread --threads ${GUNICORN_THREADS:-4} --bind 0.0.0.0:${PORT:-7860} --timeout 120 --access-logfile - --error-logfile - app:app"]
