---
title: PhishGuard API
emoji: 🛡️
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
---

# PhishGuard — Real-Time Phishing URL Detection

ML-powered phishing detection backend (Random Forest + XGBoost soft-voting ensemble, 36 lexical/URL features, calibrated threshold τ = 0.42) with SHAP explanations, async DNS/TLS + threat-intel enrichment, rate limiting, caching, and analytics.

## API Endpoints
- `GET /health` — service status & loaded model info
- `POST /predict` — analyze a single URL (`{"url": "https://..."}`)
- `POST /predict/batch` — analyze up to 20 URLs
- `GET /analytics/summary` & `GET /analytics/threat-feed` — live stats & threat feed export
- `GET /metrics` — Prometheus / JSON observability metrics
