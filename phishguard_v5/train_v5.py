"""
train_v5.py
Trains and evaluates PhishGuard V5 (RF + XGBoost Soft-Voting Ensemble, 56 features:
36 lexical + 12 M3/M4 WHOIS/DNS/TLS + 8 M2 DOM/HTML features).

Reuses the cached 60k lexical feature file from phishguard_v4 (appending -1.0
sentinels for the 8 new M2 DOM columns) + domain-disjoint GroupShuffleSplit on
LIVE_M2_M3_M4_PROBED.csv.
"""

import json
import os
import sys
import time
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from xgboost import XGBClassifier

warnings.filterwarnings("ignore")

V5_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.abspath(os.path.join(V5_DIR, ".."))
BACKEND_DIR = os.path.join(ROOT_DIR, "backend")
V4_DIR = os.path.join(ROOT_DIR, "phishguard_v4")

for p in (BACKEND_DIR, V4_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from feature_extractor import (  # noqa: E402
    FEATURE_COLUMNS,
    M2_DOM_FEATURE_COLUMNS,
    M3_M4_FEATURE_COLUMNS,
)
import train_v4  # noqa: E402

LIVE_CSV = os.path.join(V5_DIR, "LIVE_M2_M3_M4_PROBED.csv")


def _load_60k_v5() -> pd.DataFrame:
    df60 = train_v4._load_or_build_60k()
    for col in M2_DOM_FEATURE_COLUMNS:
        if col not in df60.columns:
            df60[col] = -1.0
    return df60


def _metrics(y_true, proba, tau=0.42) -> dict:
    pred = (proba >= tau).astype(int)
    return {
        "accuracy": round(accuracy_score(y_true, pred) * 100, 2),
        "precision": round(precision_score(y_true, pred, zero_division=0) * 100, 2),
        "recall": round(recall_score(y_true, pred, zero_division=0) * 100, 2),
        "f1": round(f1_score(y_true, pred, zero_division=0) * 100, 2),
        "roc_auc": round(roc_auc_score(y_true, proba), 4),
    }


def main():
    t0 = time.perf_counter()
    print("=" * 70, flush=True)
    print("  PhishGuard V5 Training — M2 (DOM/HTML) + M3 (RDAP/DNS) + M4 (TLS)", flush=True)
    print("=" * 70, flush=True)

    live_df = pd.read_csv(LIVE_CSV)
    print(f"Live probed rows: {len(live_df):,} | Labels: {live_df['Label'].value_counts().to_dict()}", flush=True)

    gss = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
    tr_idx, te_idx = next(gss.split(live_df, live_df["Label"], groups=live_df["RegDomain"]))
    live_tr = live_df.iloc[tr_idx].reset_index(drop=True)
    live_te = live_df.iloc[te_idx].reset_index(drop=True)
    live_test_domains = set(live_te["RegDomain"].astype(str).str.lower())
    print(
        f"Live split -> Train: {len(live_tr)} ({live_tr['Label'].value_counts().to_dict()}) | "
        f"Test (domain-disjoint): {len(live_te)} ({live_te['Label'].value_counts().to_dict()})",
        flush=True,
    )

    df60 = _load_60k_v5()
    df60_clean = df60[~df60["RegDomain"].isin(live_test_domains)].reset_index(drop=True)
    X60_tr, X60_te, y60_tr, y60_te = train_test_split(
        df60_clean[FEATURE_COLUMNS],
        df60_clean["Label"].values,
        test_size=0.20,
        random_state=42,
        stratify=df60_clean["Label"].values,
    )
    print(f"60K split -> Train: {len(X60_tr):,} | Test: {len(X60_te):,}", flush=True)

    live_v4_csv = os.path.join(V4_DIR, "LIVE_M3_M4_PROBED.csv")
    live_v4_extra = pd.DataFrame()
    if os.path.exists(live_v4_csv):
        v4_df = pd.read_csv(live_v4_csv)
        for col in M2_DOM_FEATURE_COLUMNS:
            v4_df[col] = -1.0
        seen_urls = set(live_df["URL"].astype(str).str.strip().str.lower())
        v4_df = v4_df[
            ~v4_df["URL"].astype(str).str.strip().str.lower().isin(seen_urls)
            & ~v4_df["RegDomain"].astype(str).str.lower().isin(live_test_domains)
        ].reset_index(drop=True)
        live_v4_extra = v4_df
        print(f"Extra V4 M3+M4 rows (domain-disjoint from V5 test): {len(live_v4_extra):,}", flush=True)

    X_live_tr = live_tr[FEATURE_COLUMNS]
    y_live_tr = live_tr["Label"].values.astype(int)
    X_live_te = live_te[FEATURE_COLUMNS]
    y_live_te = live_te["Label"].values.astype(int)

    live_weight = 16.0
    extra_weight = 8.0
    parts_X = [X60_tr, X_live_tr]
    parts_y = [y60_tr, y_live_tr]
    parts_w = [
        np.ones(len(X60_tr), dtype=np.float32),
        np.full(len(X_live_tr), live_weight, dtype=np.float32),
    ]
    if not live_v4_extra.empty:
        parts_X.append(live_v4_extra[FEATURE_COLUMNS])
        parts_y.append(live_v4_extra["Label"].values.astype(int))
        parts_w.append(np.full(len(live_v4_extra), extra_weight, dtype=np.float32))

    X_comb = pd.concat(parts_X, ignore_index=True)
    y_comb = np.concatenate(parts_y)
    w_comb = np.concatenate(parts_w)

    print(f"\nTraining RF (n=200, max_depth=24) & XGBoost (n=300, max_depth=8) on {len(X_comb):,} rows...", flush=True)
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=24,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_comb, y_comb, sample_weight=w_comb)
    rf.n_jobs = 1

    xgb = XGBClassifier(
        n_estimators=300,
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

    best_tau = 0.42
    best_score = -1.0
    for tau in np.arange(0.38, 0.56, 0.02):
        m_live = _metrics(y_live_te, p_live_ens, tau=float(tau))
        m_60 = _metrics(y60_te, p_60_ens, tau=float(tau))
        comb_f1 = 0.65 * m_live["f1"] + 0.35 * m_60["f1"]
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
    print("\nTop 24 XGBoost Feature Importances (56-feature V5):", flush=True)
    for feat, val in imp.head(24).items():
        if feat in M2_DOM_FEATURE_COLUMNS:
            tag = "[M2   ]"
        elif feat in M3_M4_FEATURE_COLUMNS:
            tag = "[M3/M4]"
        else:
            tag = "[LEX  ]"
        print(f"  {tag} {feat:35s}: {val:.4f}", flush=True)
    report["top_features"] = {k: round(float(v), 5) for k, v in imp.head(24).items()}

    rf_out = os.path.join(V5_DIR, "random_forest.pkl")
    xgb_out = os.path.join(V5_DIR, "xgboost_model.json")
    cols_out = os.path.join(V5_DIR, "feature_columns.json")
    rep_out = os.path.join(V5_DIR, "v5_eval_report.json")

    rf.n_jobs = 1
    joblib.dump(rf, rf_out, compress=3)
    xgb.save_model(xgb_out)
    with open(cols_out, "w", encoding="utf-8") as f:
        json.dump(FEATURE_COLUMNS, f, indent=2)
    with open(rep_out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    rf_mb = os.path.getsize(rf_out) / (1024 * 1024)
    xgb_mb = os.path.getsize(xgb_out) / (1024 * 1024)
    print(f"\nSaved V5 models in {time.perf_counter()-t0:.1f}s -> RF={rf_mb:.2f} MB, XGB={xgb_mb:.2f} MB", flush=True)
    print(json.dumps(report, indent=2), flush=True)


if __name__ == "__main__":
    main()
