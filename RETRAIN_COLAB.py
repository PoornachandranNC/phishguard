"""
RETRAIN_COLAB.py
====================================================================
Complete retraining pipeline for PhishGuard ensemble model.
Run each STEP as a separate cell in Google Colab.

Changes from original training:
  1. URLs normalized: https:// added to legit, http:// to bare phishing
  2. Suspicious_Path_Depth removed (identical to URL_Depth)
  3. Final feature count: 36 (was 37)
====================================================================
"""

# ----------------------------------------------------------------
# STEP 1 - Mount Google Drive and install dependencies
# ----------------------------------------------------------------
from google.colab import drive
drive.mount('/content/drive')

import subprocess
subprocess.run(["pip", "install", "tldextract", "-q"])
print("Drive mounted and dependencies ready")

# ----------------------------------------------------------------
# STEP 2 - Set paths
#   Change DATASET_PATH to wherever your FINAL_DATASET.csv is
#   Change EXPORT_DIR  to where you want model files saved
# ----------------------------------------------------------------
import os

DATASET_PATH = "/content/drive/MyDrive/FINAL_DATASET.csv"
EXPORT_DIR   = "/content/drive/MyDrive/phishguard_v2/"

os.makedirs(EXPORT_DIR, exist_ok=True)
print("Dataset path :", DATASET_PATH)
print("Export folder:", EXPORT_DIR)

# ----------------------------------------------------------------
# STEP 3 - Load dataset and normalize URLs
# ----------------------------------------------------------------
import pandas as pd

df = pd.read_csv(DATASET_PATH)
print(f"Dataset loaded: {len(df):,} rows")
print(f"  Legitimate : {(df['Label']==0).sum():,}")
print(f"  Phishing   : {(df['Label']==1).sum():,}")

def normalize_url(url, label):
    """
    Legitimate (label=0): Add https:// to bare domains.
    Phishing   (label=1): Add http:// to bare URLs (no scheme).
                          If scheme already exists, keep as-is.
    """
    url = str(url).strip()
    if not url.startswith(('http://', 'https://')):
        if label == 0:
            url = 'https://' + url
        else:
            url = 'http://' + url
    return url

df['URL'] = df.apply(lambda row: normalize_url(row['URL'], row['Label']), axis=1)

legit = df[df['Label']==0]['URL']
phish = df[df['Label']==1]['URL']
print("URL Normalization complete:")
print(f"  Legit  https:// : {legit.str.startswith('https://').sum():,} ({legit.str.startswith('https://').mean()*100:.1f}%)")
print(f"  Phish  https:// : {phish.str.startswith('https://').sum():,} ({phish.str.startswith('https://').mean()*100:.1f}%)")
print(f"  Phish  http://  : {phish.str.startswith('http://').sum():,} ({phish.str.startswith('http://').mean()*100:.1f}%)")
print(f"  Sample legit : {legit.iloc[0]}")
print(f"  Sample phish : {phish.iloc[0]}")

# ----------------------------------------------------------------
# STEP 4 - Define 36 feature columns (Suspicious_Path_Depth removed)
# ----------------------------------------------------------------
FEATURE_COLUMNS = [
    "URL_Length", "Domain_Length", "Path_Length", "Query_Length",
    "Dot_Count", "Hyphen_Count", "Underscore_Count", "Slash_Count",
    "Digit_Count", "At_Count", "Question_Count", "Equal_Count",
    "Ampersand_Count", "Percent_Count", "Special_Character_Count",
    "Subdomain_Count", "URL_Depth", "IP_Present", "WWW_Present",
    "HTTPS_Present", "HTTP_Present", "DoubleSlash_Present",
    "Shortened_URL", "Suspicious_Keyword_Count", "Brand_Name_Present",
    "Digit_Ratio", "Special_Character_Ratio", "URL_Entropy",
    "Suspicious_TLD", "Hostname_Token_Count", "Average_Token_Length",
    "Longest_Token_Length", "Domain_Entropy", "Brand_Misuse_Score",
    "Max_Consecutive_Digits", "Max_Consecutive_Special_Characters",
]
# Suspicious_Path_Depth REMOVED - identical calculation to URL_Depth

print(f"Feature columns: {len(FEATURE_COLUMNS)} (Suspicious_Path_Depth removed)")

# ----------------------------------------------------------------
# STEP 5 - Feature extraction from normalized URLs
# ----------------------------------------------------------------
import re, math
from collections import Counter
from urllib.parse import urlparse
import tldextract

SHORTENERS = [
    "bit.ly","tinyurl.com","goo.gl","t.co","ow.ly","is.gd","buff.ly",
    "cutt.ly","tiny.cc","rebrand.ly","shorturl.at","rb.gy","lnkd.in",
    "adf.ly","soo.gd","s2r.co","v.gd","cli.re","shorte.st","qr.ae",
    "tiny.one","bl.ink","tiny.ie","short.io","linktr.ee",
]
SUSPICIOUS_KEYWORDS = [
    "login","logon","signin","signup","verify","verification","secure",
    "security","update","account","confirm","password","wallet","bank",
    "payment","invoice","billing","reward","gift","bonus","claim","prize",
    "win","limited","urgent","alert","suspended","expired","unlock",
    "authenticate","otp","reset","recover","support","customer","service",
    "identity","credit","debit",
]
BRAND_KEYWORDS = [
    "google","gmail","yahoo","outlook","hotmail","microsoft","office",
    "office365","onedrive","windows","azure","teams","live","apple",
    "icloud","itunes","mac","facebook","instagram","whatsapp","twitter",
    "x","linkedin","snapchat","tiktok","discord","telegram","amazon",
    "flipkart","ebay","aliexpress","shopify","paypal","paytm","phonepe",
    "gpay","googlepay","upi","stripe","visa","mastercard","bank","hdfc",
    "icici","sbi","axis","kotak","canara","unionbank","pnb","bob",
    "bankofamerica","wellsfargo","citibank","chase","hsbc","github",
    "gitlab","bitbucket","dropbox","adobe","oracle","aws","amazonaws",
    "cloudflare","netflix","spotify","fedex","dhl","ups","binance",
    "coinbase","metamask",
]
SUSPICIOUS_TLDS = [
    "xyz","top","click","shop","online","site","live","club","work",
    "loan","gq","tk","ml","cf","ga","pw","buzz","fit","rest","monster","cam",
]

def extract_features(url):
    url  = str(url)
    temp = url if url.startswith(('http://', 'https://')) else 'http://' + url
    parsed    = urlparse(temp)
    extracted = tldextract.extract(temp)

    url_len    = len(url)
    domain_len = len(parsed.netloc)
    path_len   = len(parsed.path)
    query_len  = len(parsed.query)

    dot_count        = url.count('.')
    hyphen_count     = url.count('-')
    underscore_count = url.count('_')
    slash_count      = url.count('/')
    digit_count      = sum(c.isdigit() for c in url)
    at_count         = url.count('@')
    question_count   = url.count('?')
    equal_count      = url.count('=')
    ampersand_count  = url.count('&')
    percent_count    = url.count('%')
    special_count    = len(re.findall(r'[^A-Za-z0-9]', url))

    sub = extracted.subdomain
    subdomain_count = 0 if sub == '' else len(sub.split('.'))
    url_depth    = len([x for x in parsed.path.split('/') if x])
    ip_present   = 1 if re.search(r'(\d{1,3}\.){3}\d{1,3}', parsed.netloc) else 0
    www_present  = 1 if sub.startswith('www') else 0
    https_present = 1 if url.startswith('https://') else 0
    http_present  = 1 if url.startswith('http://')  else 0
    double_slash  = 1 if '//' in parsed.path else 0

    url_lower   = url.lower()
    shortened   = int(any(s in url_lower for s in SHORTENERS))
    sus_kw_cnt  = sum(w in url_lower for w in SUSPICIOUS_KEYWORDS)
    brand_pres  = int(any(w in url_lower for w in BRAND_KEYWORDS))
    digit_ratio   = digit_count / url_len if url_len > 0 else 0
    special_ratio = special_count / url_len if url_len > 0 else 0
    prob  = [n / url_len for n in Counter(url).values()] if url_len > 0 else [1]
    ent   = -sum(p * math.log2(p) for p in prob)
    sus_tld = int(extracted.suffix in SUSPICIOUS_TLDS)

    hostname = parsed.hostname or ''
    hn_lower = hostname.lower()
    tokens   = [t for t in re.split(r'[.\-]', hn_lower) if t]
    hn_tok   = len(tokens)
    avg_tok  = sum(len(t) for t in tokens) / len(tokens) if tokens else 0
    lng_tok  = max((len(t) for t in tokens), default=0)

    dom = extracted.domain.lower()
    if dom:
        c = Counter(dom)
        dom_ent = round(-sum((v/len(dom)) * math.log2(v/len(dom)) for v in c.values()), 4)
    else:
        dom_ent = 0.0

    b_cnt = sum(1 for b in BRAND_KEYWORDS if b in hn_lower)
    s_cnt = sum(1 for k in SUSPICIOUS_KEYWORDS if k in hn_lower)
    brand_misuse = (b_cnt + s_cnt) if (b_cnt > 0 and s_cnt > 0) else 0

    mcd = max((len(s) for s in re.findall(r'\d+', url)), default=0)
    mcs = max((len(s) for s in re.findall(r'[^a-zA-Z0-9]+', url)), default=0)

    return [
        url_len, domain_len, path_len, query_len,
        dot_count, hyphen_count, underscore_count, slash_count,
        digit_count, at_count, question_count, equal_count,
        ampersand_count, percent_count, special_count,
        subdomain_count, url_depth, ip_present, www_present,
        https_present, http_present, double_slash,
        shortened, sus_kw_cnt, brand_pres,
        digit_ratio, special_ratio, ent,
        sus_tld, hn_tok, avg_tok, lng_tok, dom_ent, brand_misuse,
        mcd, mcs,
    ]

import numpy as np
print("Extracting 36 features from 60,000 normalized URLs...")
rows = [extract_features(u) for u in df['URL']]
X    = pd.DataFrame(rows, columns=FEATURE_COLUMNS)
y    = df['Label'].values
print(f"Feature matrix shape: {X.shape}")

# ----------------------------------------------------------------
# STEP 6 - Train / Test split (80/20 stratified)
# ----------------------------------------------------------------
from sklearn.model_selection import train_test_split

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"Train: {len(X_train):,} rows  |  Test: {len(X_test):,} rows")

# ----------------------------------------------------------------
# STEP 7 - Train Random Forest
# ----------------------------------------------------------------
from sklearn.ensemble import RandomForestClassifier

print("Training Random Forest (300 trees)...")
rf = RandomForestClassifier(
    n_estimators=300,
    max_depth=20,
    min_samples_split=5,
    min_samples_leaf=2,
    n_jobs=-1,
    random_state=42,
)
rf.fit(X_train, y_train)
print("Random Forest trained")

# ----------------------------------------------------------------
# STEP 8 - Train XGBoost
# ----------------------------------------------------------------
from xgboost import XGBClassifier

print("Training XGBoost (300 estimators)...")
xgb = XGBClassifier(
    n_estimators=300,
    max_depth=6,
    learning_rate=0.1,
    subsample=0.8,
    colsample_bytree=0.8,
    n_jobs=-1,
    random_state=42,
    eval_metric='logloss',
    verbosity=0,
)
xgb.fit(X_train, y_train)
print("XGBoost trained")

# ----------------------------------------------------------------
# STEP 9 - Evaluate both models and ensemble
# ----------------------------------------------------------------
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, confusion_matrix
)

rf_proba  = rf.predict_proba(X_test)
xgb_proba = xgb.predict_proba(X_test)
ens_proba = 0.5 * rf_proba + 0.5 * xgb_proba

rf_pred  = (rf_proba[:,1]  >= 0.5).astype(int)
xgb_pred = (xgb_proba[:,1] >= 0.5).astype(int)
ens_pred = (ens_proba[:,1] >= 0.5).astype(int)

def show_metrics(name, y_true, y_pred, y_prob):
    acc  = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred)
    rec  = recall_score(y_true, y_pred)
    f1   = f1_score(y_true, y_pred)
    auc  = roc_auc_score(y_true, y_prob)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    print(f"\n  {name}")
    print(f"  Accuracy  : {acc*100:.2f}%")
    print(f"  Precision : {prec*100:.2f}%")
    print(f"  Recall    : {rec*100:.2f}%")
    print(f"  F1-Score  : {f1*100:.2f}%")
    print(f"  ROC-AUC   : {auc:.4f}")
    print(f"  TP={tp:,}  FP={fp:,}  TN={tn:,}  FN={fn:,}")
    print(f"  False Alarm Rate : {fp/(fp+tn)*100:.2f}%")
    print(f"  Miss Rate        : {fn/(fn+tp)*100:.2f}%")

print("=" * 55)
print("  EVALUATION RESULTS")
print("=" * 55)
show_metrics("Random Forest  (solo)", y_test, rf_pred,  rf_proba[:,1])
show_metrics("XGBoost        (solo)", y_test, xgb_pred, xgb_proba[:,1])
show_metrics("Ensemble 50/50 (final)", y_test, ens_pred, ens_proba[:,1])

print("\n  Top 10 Features - Random Forest:")
rf_fi = sorted(zip(FEATURE_COLUMNS, rf.feature_importances_), key=lambda x: x[1], reverse=True)[:10]
for feat, imp in rf_fi:
    print(f"    {feat:<42} {imp:.4f}")

print("\n  Top 10 Features - XGBoost (by gain):")
xgb_fi = xgb.get_booster().get_score(importance_type='gain')
total   = sum(xgb_fi.values())
for feat, gain in sorted(xgb_fi.items(), key=lambda x: x[1], reverse=True)[:10]:
    print(f"    {feat:<42} {gain/total:.4f}")

# ----------------------------------------------------------------
# STEP 10 - Save models and feature list to Google Drive
# ----------------------------------------------------------------
import joblib, json

RF_SAVE_PATH   = os.path.join(EXPORT_DIR, "random_forest.pkl")
XGB_SAVE_PATH  = os.path.join(EXPORT_DIR, "xgboost_model.json")
FEAT_SAVE_PATH = os.path.join(EXPORT_DIR, "feature_columns.json")

joblib.dump(rf, RF_SAVE_PATH, compress=3)
print(f"Random Forest saved  -> {RF_SAVE_PATH}")

xgb.get_booster().save_model(XGB_SAVE_PATH)
print(f"XGBoost saved        -> {XGB_SAVE_PATH}")

with open(FEAT_SAVE_PATH, "w") as f:
    json.dump(FEATURE_COLUMNS, f, indent=2)
print(f"Feature list saved   -> {FEAT_SAVE_PATH}  ({len(FEATURE_COLUMNS)} features)")

# ----------------------------------------------------------------
# STEP 11 - Sanity check: reload and test predictions
# ----------------------------------------------------------------
rf_loaded  = joblib.load(RF_SAVE_PATH)
xgb_loaded = XGBClassifier()
xgb_loaded.load_model(XGB_SAVE_PATH)

sample = {col: 0 for col in FEATURE_COLUMNS}

phish_feats = {**sample,
    "URL_Length": 72, "Slash_Count": 5, "URL_Depth": 3,
    "HTTP_Present": 1, "Suspicious_TLD": 1,
    "Suspicious_Keyword_Count": 3, "Brand_Name_Present": 1,
    "Special_Character_Count": 12, "URL_Entropy": 4.5,
}
legit_feats = {**sample,
    "URL_Length": 14, "Slash_Count": 2, "URL_Depth": 0,
    "HTTPS_Present": 1, "Brand_Name_Present": 1,
    "URL_Entropy": 3.1, "Domain_Entropy": 2.8,
}

print("\nSanity Predictions (reloaded models):")
for name, feats in [("Phishing sample", phish_feats), ("Legit sample", legit_feats)]:
    X_s   = pd.DataFrame([feats], columns=FEATURE_COLUMNS)
    p_rf  = rf_loaded.predict_proba(X_s)[0]
    p_xgb = xgb_loaded.predict_proba(X_s)[0]
    p_ens = 0.5 * p_rf + 0.5 * p_xgb
    verdict = "Phishing" if p_ens[1] >= 0.5 else "Legitimate"
    print(f"  {name:<20} -> {verdict}  (phish={p_ens[1]:.4f}, legit={p_ens[0]:.4f})")

# ----------------------------------------------------------------
# DONE
# ----------------------------------------------------------------
print("\n" + "=" * 55)
print("  ALL DONE")
print("=" * 55)
print(f"  Features: {len(FEATURE_COLUMNS)} (Suspicious_Path_Depth removed)")
print(f"  Files saved to: {EXPORT_DIR}")
print("\n  Download and copy to E:\\urldemo\\:")
for fname in sorted(os.listdir(EXPORT_DIR)):
    size = os.path.getsize(os.path.join(EXPORT_DIR, fname))
    print(f"    {fname:<30} {size/1024/1024:.2f} MB")
print("\n  Then update backend/feature_extractor.py:")
print("  1. Change _normalize_url() to ADD https:// instead of stripping")
print("  2. Remove Suspicious_Path_Depth from FEATURE_COLUMNS (37 -> 36)")
print("  3. Remove sus_path_depth calculation from _advanced_features()")
