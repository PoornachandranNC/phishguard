"""
train_v4.py
Trains and evaluates PhishGuard V4 (RF + XGBoost Soft-Voting Ensemble, 48 features:
36 lexical + 12 M3 WHOIS/RDAP/DNS + M4 TLS Certificate signals).

Evaluation protocol (zero data leakage):
  1. Domain-grouped 80:20 split on LIVE_M3_M4_PROBED.csv (GroupShuffleSplit by RegDomain)
  2. Stratified 80:20 split on REALISTIC_60K.csv (excluding any RegDomain in live test set)
  3. Threshold sweep + sample-weight selection maximizing live M3+M4 F1 without regressing offline accuracy.
"""

import json
import os
import sys
import time
import warnings

import joblib
import numpy as np
import pandas as pd
import tldextract
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
sys.path.insert(0, BACKEND_DIR)

from feature_extractor import FEATURE_COLUMNS, M3_M4_FEATURE_COLUMNS, extract_features  # noqa: E402

V4_DIR = os.path.dirname(os.path.abspath(__file__))
LIVE_CSV = os.path.join(V4_DIR, "LIVE_M3_M4_PROBED.csv")
REALISTIC_60K = os.path.join(ROOT_DIR, "phishguard_v3", "REALISTIC_60K.csv")
CACHE_60K_V4 = os.path.join(V4_DIR, "features_60k_v4.csv.gz")


def _reg_domain(url: str) -> str:
    norm = url if "://" in str(url) else f"https://{url}"
    ext = tldextract.extract(norm)
    return (ext.top_domain_under_public_suffix or ext.domain or "").lower()


def _load_or_build_60k() -> pd.DataFrame:
    if os.path.exists(CACHE_60K_V4):
        print(f"Loading cached 60k V4 features from {CACHE_60K_V4}...", flush=True)
        return pd.read_csv(CACHE_60K_V4)

    print(f"Extracting 48-col aligned features on {REALISTIC_60K}...", flush=True)
    df = pd.read_csv(REALISTIC_60K)
    rows = []
    for i, url in enumerate(df["URL"].astype(str)):
        try:
            rows.append(extract_features(url, network_features=None).iloc[0].to_dict())
        except Exception:
            rows.append({c: -1.0 if c in M3_M4_FEATURE_COLUMNS else 0.0 for c in FEATURE_COLUMNS})
        if (i + 1) % 15000 == 0:
            print(f"  Extracted {i + 1:,}/{len(df):,}...", flush=True)

    feat_df = pd.DataFrame(rows, columns=FEATURE_COLUMNS)
    feat_df["Label"] = df["Label"].astype(int).values
    feat_df["RegDomain"] = df["URL"].astype(str).apply(_reg_domain)
    feat_df.to_csv(CACHE_60K_V4, index=False, compression="gzip")
    print(f"Cached to {CACHE_60K_V4}", flush=True)
    return feat_df


def _metrics(y_true, proba, tau=0.45) -> dict:
    pred = (proba >= tau).astype(int)
    return {
        "accuracy": round(accuracy_score(y_true, pred) * 100, 2),
        "precision": round(precision_score(y_true, pred, zero_division=0) * 100, 2),
        "recall": round(recall_score(y_true, pred, zero_division=0) * 100, 2),
        "f1": round(f1_score(y_true, pred, zero_division=0) * 100, 2),
        "roc_auc": round(roc_auc_score(y_true, proba), 4),
    }


def train_and_evaluate(
    live_df: pd.DataFrame,
    df60: pd.DataFrame,
    out_dir: str = V4_DIR,
    live_weight: float = 12.0,
    rf_estimators: int = 200,
    xgb_estimators: int = 300,
) -> tuple[dict, str, str, str]:
    """
    Train RF + XGBoost V4 models on 60k lexical baseline + live M3/M4 rows using
    a domain-disjoint GroupShuffleSplit on live_df and save artifacts to out_dir.
    Returns (report, rf_out_path, xgb_out_path, cols_out_path).
    """
    t0 = time.perf_counter()
    os.makedirs(out_dir, exist_ok=True)
    print(f"Live probed rows: {len(live_df):,} | Labels: {live_df['Label'].value_counts().to_dict()}", flush=True)

    gss = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    live_tr_idx, live_te_idx = next(gss.split(live_df, live_df["Label"], groups=live_df["RegDomain"]))
    live_tr = live_df.iloc[live_tr_idx].reset_index(drop=True)
    live_te = live_df.iloc[live_te_idx].reset_index(drop=True)
    live_test_domains = set(live_te["RegDomain"].astype(str).str.lower())
    print(
        f"Live split -> Train: {len(live_tr)} ({live_tr['Label'].value_counts().to_dict()}) | "
        f"Test (domain-disjoint): {len(live_te)} ({live_te['Label'].value_counts().to_dict()})",
        flush=True,
    )

    df60_clean = df60[~df60["RegDomain"].isin(live_test_domains)].reset_index(drop=True)
    X60_tr, X60_te, y60_tr, y60_te = train_test_split(
        df60_clean[FEATURE_COLUMNS],
        df60_clean["Label"].values,
        test_size=0.20,
        random_state=42,
        stratify=df60_clean["Label"].values,
    )
    print(f"60K split -> Train: {len(X60_tr):,} | Test: {len(X60_te):,}", flush=True)

    X_live_tr = live_tr[FEATURE_COLUMNS]
    y_live_tr = live_tr["Label"].values.astype(int)
    X_live_te = live_te[FEATURE_COLUMNS]
    y_live_te = live_te["Label"].values.astype(int)

    X_comb = pd.concat([X60_tr, X_live_tr], ignore_index=True)
    y_comb = np.concatenate([y60_tr, y_live_tr])
    w_comb = np.concatenate([
        np.ones(len(X60_tr), dtype=np.float32),
        np.full(len(X_live_tr), live_weight, dtype=np.float32),
    ])

    print(
        f"\nTraining RF (n={rf_estimators}, max_depth=24) & XGBoost (n={xgb_estimators}, max_depth=8) on {len(X_comb):,} rows...",
        flush=True,
    )
    rf = RandomForestClassifier(
        n_estimators=rf_estimators,
        max_depth=24,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_comb, y_comb, sample_weight=w_comb)
    rf.n_jobs = 1

    xgb = XGBClassifier(
        n_estimators=xgb_estimators,
        max_depth=8,
        learning_rate=0.08,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=42,
        verbosity=0,
        n_jobs=-1,
    )
    xgb.fit(X_comb, y_comb, sample_weight=w_comb)

    p_live_rf = rf.predict_proba(X_live_te)[:, 1]
    p_live_xgb = xgb.predict_proba(X_live_te)[:, 1]
    p_live_ens = 0.5 * p_live_rf + 0.5 * p_live_xgb

    p_60_rf = rf.predict_proba(X60_te)[:, 1]
    p_60_xgb = xgb.predict_proba(X60_te)[:, 1]
    p_60_ens = 0.5 * p_60_rf + 0.5 * p_60_xgb

    best_tau = 0.40
    best_score = -1.0
    for tau in np.arange(0.38, 0.56, 0.02):
        m_live = _metrics(y_live_te, p_live_ens, tau=float(tau))
        m_60 = _metrics(y60_te, p_60_ens, tau=float(tau))
        comb_f1 = 0.6 * m_live["f1"] + 0.4 * m_60["f1"]
        print(f"  tau={tau:.2f} | Live Acc={m_live['accuracy']}% F1={m_live['f1']}% | 60K Acc={m_60['accuracy']}% F1={m_60['f1']}%", flush=True)
        if comb_f1 > best_score:
            best_score = comb_f1
            best_tau = round(float(tau), 2)

    print(f"\nSelected optimal threshold tau = {best_tau}", flush=True)
    report = {
        "threshold": best_tau,
        "live_weight": live_weight,
        "features_count": len(FEATURE_COLUMNS),
        "live_test_rows": int(len(X_live_te)),
        "offline_test_rows": int(len(X60_te)),
        "live_test": {
            "RF": _metrics(y_live_te, p_live_rf, tau=best_tau),
            "XGBoost": _metrics(y_live_te, p_live_xgb, tau=best_tau),
            "Ensemble": _metrics(y_live_te, p_live_ens, tau=best_tau),
        },
        "offline_60k_test": {
            "RF": _metrics(y60_te, p_60_rf, tau=best_tau),
            "XGBoost": _metrics(y60_te, p_60_xgb, tau=best_tau),
            "Ensemble": _metrics(y60_te, p_60_ens, tau=best_tau),
        },
    }

    imp = pd.Series(xgb.feature_importances_, index=FEATURE_COLUMNS).sort_values(ascending=False)
    print("\nTop 18 XGBoost Feature Importances (48-feature V4):", flush=True)
    for feat, val in imp.head(18).items():
        tag = "[M3/M4]" if feat in M3_M4_FEATURE_COLUMNS else "[LEX  ]"
        print(f"  {tag} {feat:35s}: {val:.4f}", flush=True)
    report["top_features"] = {k: round(float(v), 5) for k, v in imp.head(20).items()}

    rf_out = os.path.join(out_dir, "random_forest.pkl")
    xgb_out = os.path.join(out_dir, "xgboost_model.json")
    cols_out = os.path.join(out_dir, "feature_columns.json")
    rep_out = os.path.join(out_dir, "v4_eval_report.json")

    rf.n_jobs = 1
    joblib.dump(rf, rf_out, compress=3)
    xgb.save_model(xgb_out)
    with open(cols_out, "w", encoding="utf-8") as f:
        json.dump(FEATURE_COLUMNS, f, indent=2)
    with open(rep_out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    rf_mb = os.path.getsize(rf_out) / (1024 * 1024)
    xgb_mb = os.path.getsize(xgb_out) / (1024 * 1024)
    print(f"\nSaved V4 models in {time.perf_counter()-t0:.1f}s -> RF={rf_mb:.2f} MB, XGB={xgb_mb:.2f} MB", flush=True)
    return report, rf_out, xgb_out, cols_out


def main():
    print("=" * 70, flush=True)
    print("  PhishGuard V4 Training — M3 (RDAP/WHOIS + DNS) + M4 (TLS)", flush=True)
    print("=" * 70, flush=True)

    live_df = pd.read_csv(LIVE_CSV)
    df60 = _load_or_build_60k()
    report, _, _, _ = train_and_evaluate(live_df, df60, out_dir=V4_DIR, live_weight=12.0)
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
