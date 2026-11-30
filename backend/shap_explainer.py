"""
shap_explainer.py
SHAP explanations for the RF + XGBoost Voting ensemble.

Modes (via SHAP_MODE env var):
  - "full" (default): Uses shap.TreeExplainer on RF + XGBoost (~135 MB extra RAM).
  - "xgb_native":     Uses XGBoost's built-in C++ TreeSHAP (pred_contribs=True)
                      without importing `shap`, saving ~135 MB RAM so the container
                      fits cleanly inside 512 MB free-tier hosts (e.g. Render Free).
"""

import os
import numpy as np
import pandas as pd

_EXPLAINER_CACHE: dict[int, object] = {}


def _get_tree_explainer(estimator):
    import shap

    key = id(estimator)
    exp = _EXPLAINER_CACHE.get(key)
    if exp is None:
        exp = shap.TreeExplainer(estimator)
        _EXPLAINER_CACHE[key] = exp
    return exp


def _extract_estimators(model):
    from xgboost import XGBClassifier as XGBCls

    if hasattr(model, "named_estimators_"):
        estimators = dict(model.named_estimators_)
        return estimators.get("rf"), estimators.get("xgb")
    if isinstance(model, XGBCls):
        return None, model
    if hasattr(model, "estimators_"):
        rf = model.estimators_[0] if len(model.estimators_) > 0 else None
        xgb = model.estimators_[1] if len(model.estimators_) > 1 else None
        return rf, xgb
    return None, None


def _xgb_native_shap(xgb, X: pd.DataFrame) -> np.ndarray:
    import xgboost as xgb_lib

    dmat = xgb_lib.DMatrix(X, feature_names=list(X.columns))
    contribs = xgb.get_booster().predict(dmat, pred_contribs=True)
    # Last column is expected bias term; first n_features columns are per-feature SHAP values
    return np.asarray(contribs[0, :-1], dtype=float).ravel()


def get_shap_explanation(model, X: pd.DataFrame, top_n: int = 10) -> list[dict]:
    """
    Compute SHAP-based feature contributions for a single prediction.
    Handles SoftVotingEnsemble, VotingClassifier (RF+XGBoost), and plain estimators.
    """
    rf, xgb = _extract_estimators(model)
    if rf is None and xgb is None:
        return []

    shap_mode = os.environ.get("SHAP_MODE", "full").strip().lower()
    shap_values_list = []

    if shap_mode == "xgb_native":
        if xgb is not None:
            try:
                shap_values_list.append(_xgb_native_shap(xgb, X))
            except Exception as e:
                print(f"[SHAP] XGBoost native SHAP error: {e}")
    else:
        # ── Random Forest ──────────────────────────────────────
        if rf is not None:
            try:
                rf_explainer = _get_tree_explainer(rf)
                rf_sv = rf_explainer.shap_values(X)
                if isinstance(rf_sv, np.ndarray):
                    if rf_sv.ndim == 3:
                        rf_phishing = rf_sv[0, :, 1]
                    elif rf_sv.ndim == 2:
                        rf_phishing = rf_sv[0]
                    else:
                        rf_phishing = rf_sv
                elif isinstance(rf_sv, list):
                    rf_phishing = np.array(rf_sv[1][0])
                else:
                    rf_phishing = np.array(rf_sv)
                shap_values_list.append(np.asarray(rf_phishing, dtype=float).ravel())
            except Exception as e:
                print(f"[SHAP] RF explainer error: {e}")

        # ── XGBoost ────────────────────────────────────────────
        if xgb is not None:
            try:
                xgb_explainer = _get_tree_explainer(xgb)
                xgb_sv = xgb_explainer.shap_values(X)
                if isinstance(xgb_sv, np.ndarray):
                    if xgb_sv.ndim == 3:
                        xgb_phishing = xgb_sv[0, :, 1]
                    elif xgb_sv.ndim == 2:
                        xgb_phishing = xgb_sv[0]
                    else:
                        xgb_phishing = xgb_sv
                elif isinstance(xgb_sv, list):
                    xgb_phishing = np.array(xgb_sv[1][0])
                else:
                    xgb_phishing = np.array(xgb_sv)
                shap_values_list.append(np.asarray(xgb_phishing, dtype=float).ravel())
            except Exception as e:
                print(f"[SHAP] XGBoost explainer error: {e}")

    if not shap_values_list:
        return []

    combined = np.mean(shap_values_list, axis=0)
    feature_names = list(X.columns)
    contributions = [
        {
            "feature": feature_names[i],
            "shap_value": float(combined[i]),
            "impact": "phishing" if combined[i] > 0 else "legitimate",
        }
        for i in range(len(feature_names))
    ]
    contributions.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
    return contributions[:top_n]
