"""
shap_explainer.py
SHAP explanations for the RF + XGBoost Voting ensemble.
Uses TreeExplainer on each sub-estimator separately,
then combines with equal weights [1, 1].
"""

import numpy as np
import shap
import pandas as pd

# Cache TreeExplainers by estimator identity so they aren't rebuilt on every request
_EXPLAINER_CACHE: dict[int, shap.TreeExplainer] = {}


def _get_tree_explainer(estimator) -> shap.TreeExplainer:
    key = id(estimator)
    exp = _EXPLAINER_CACHE.get(key)
    if exp is None:
        exp = shap.TreeExplainer(estimator)
        _EXPLAINER_CACHE[key] = exp
    return exp


def get_shap_explanation(model, X: pd.DataFrame, top_n: int = 10) -> list[dict]:
    """
    Compute SHAP-based feature contributions for a single prediction.
    Handles SoftVotingEnsemble, VotingClassifier (RF+XGBoost), and plain estimators.
    """
    from xgboost import XGBClassifier as XGBCls

    shap_values_list = []

    # ── Detect model type ─────────────────────────────────────
    if hasattr(model, "named_estimators_"):
        estimators = dict(model.named_estimators_)
        rf = estimators.get("rf")
        xgb = estimators.get("xgb")
    elif isinstance(model, XGBCls):
        rf = None
        xgb = model
    elif hasattr(model, "estimators_"):
        rf = model.estimators_[0] if len(model.estimators_) > 0 else None
        xgb = model.estimators_[1] if len(model.estimators_) > 1 else None
    else:
        return []

    # ── Random Forest ──────────────────────────────────────────
    if rf is not None:
        try:
            rf_explainer = _get_tree_explainer(rf)
            rf_sv = rf_explainer.shap_values(X)
            if isinstance(rf_sv, np.ndarray):
                if rf_sv.ndim == 3:  # shape (1, n_features, 2)
                    rf_phishing = rf_sv[0, :, 1]
                elif rf_sv.ndim == 2:  # shape (1, n_features)
                    rf_phishing = rf_sv[0]
                else:
                    rf_phishing = rf_sv
            elif isinstance(rf_sv, list):  # list of [class0, class1]
                rf_phishing = np.array(rf_sv[1][0])
            else:
                rf_phishing = np.array(rf_sv)
            shap_values_list.append(np.asarray(rf_phishing, dtype=float).ravel())
        except Exception as e:
            print(f"[SHAP] RF explainer error: {e}")

    # ── XGBoost ────────────────────────────────────────────────
    if xgb is not None:
        try:
            xgb_explainer = _get_tree_explainer(xgb)
            xgb_sv = xgb_explainer.shap_values(X)
            if isinstance(xgb_sv, np.ndarray):
                if xgb_sv.ndim == 3:  # shape (1, n_features, 2)
                    xgb_phishing = xgb_sv[0, :, 1]
                elif xgb_sv.ndim == 2:  # shape (1, n_features)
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
