"""
timing_benchmark.py — V3 Inference Latency Benchmark
Measures per-URL prediction time for feature extraction + ensemble inference.
Uses V3 models (random_forest.pkl + xgboost_model.json) with threshold τ = 0.42.
"""
import time
import warnings
import json
import joblib
import numpy as np
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'backend'))
from feature_extractor import extract_features
from xgboost import XGBClassifier

warnings.filterwarnings('ignore')

THRESHOLD = 0.42

# Load V3 feature columns
with open('feature_columns.json', 'r') as f:
    FEATURE_COLUMNS = json.load(f)

# Load V3 models
rf = joblib.load('random_forest.pkl')
xgb_model = XGBClassifier()
xgb_model.load_model('xgboost_model.json')

def predict_url(url):
    X_raw = extract_features(url)
    X = X_raw[FEATURE_COLUMNS]
    p_rf  = rf.predict_proba(X)
    p_xgb = xgb_model.predict_proba(X)
    avg   = (p_rf + p_xgb) / 2.0
    return int(avg[0, 1] >= THRESHOLD), avg[0, 1]


# Mix of phishing and legitimate URLs
test_urls = [
    ('http://paypal-secure-login.tk/account/verify',           'Phishing'),
    ('https://www.google.com',                                  'Legit'),
    ('http://192.168.1.1/admin/login.php?user=admin',           'Phishing'),
    ('https://github.com/openai/whisper',                       'Legit'),
    ('http://free-gift-cards-amazon.xyz/claim/promo123',        'Phishing'),
    ('https://www.youtube.com/watch?v=dQw4w9WgXcQ',            'Legit'),
    ('http://bankofamerica-secure.support/update',              'Phishing'),
    ('https://stackoverflow.com/questions/1234',                'Legit'),
    ('http://login-paypa1.com/signin/confirm?token=abc123',     'Phishing'),
    ('https://www.microsoft.com/en-us/windows',                 'Legit'),
    ('http://secure-account-verify.ru/signin',                  'Phishing'),
    ('https://www.bbc.com/news/world-us-canada',                'Legit'),
    ('http://apple-id-verification.xyz/reset',                  'Phishing'),
    ('https://en.wikipedia.org/wiki/Machine_learning',          'Legit'),
    ('http://1nstagram-login.com/auth/reset',                   'Phishing'),
    ('https://www.nytimes.com/2024/01/01/tech/ai.html',         'Legit'),
    ('http://dropbox-fileshare.gq/download/invoice.exe',        'Phishing'),
    ('https://amazon.com/dp/B08N5WRWNW',                        'Legit'),
    ('http://bit.ly/3xyz789/phish-redirect',                    'Phishing'),
    ('https://linkedin.com/in/johndoe',                         'Legit'),
]

# ── Warm-up (3 passes, excluded from timing) ──────────────────
print("Warming up model (3 passes)...")
for _ in range(3):
    for url, _ in test_urls[:5]:
        predict_url(url)
print("Warm-up complete.\n")

# ── Benchmark ─────────────────────────────────────────────────
print(f"{'URL':<55} {'Expected':<10} {'Got':<10} {'ms':>8}")
print("-" * 88)

times = []
correct = 0
for url, expected in test_urls:
    t0 = time.perf_counter()
    pred_class, phish_prob = predict_url(url)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    times.append(elapsed_ms)

    got = "Phishing" if pred_class == 1 else "Legit"
    ok  = "OK  " if got == expected else "MISS"
    if got == expected:
        correct += 1
    print(f"  {url[:53]:<53} {expected:<10} {ok} {got:<8}  {elapsed_ms:6.2f} ms")

print()
print("=" * 55)
print(f"  URLs tested       : {len(times)}")
print(f"  Correct labels    : {correct}/{len(times)}")
print(f"  Mean latency      : {np.mean(times):.2f} ms")
print(f"  Median latency    : {np.median(times):.2f} ms")
print(f"  Min latency       : {np.min(times):.2f} ms")
print(f"  Max latency       : {np.max(times):.2f} ms")
print(f"  Std deviation     : {np.std(times):.2f} ms")
print(f"  95th percentile   : {np.percentile(times, 95):.2f} ms")
print("=" * 55)
