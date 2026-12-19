"""Behavioural anomaly detection using Scikit-learn Isolation Forest.

Extracts per-account behavioural features, trains on normal (or predominantly
normal) activity WITHOUT any ground-truth labels, normalizes anomaly scores to
a consistent 0-100 scale, and computes interpretable per-feature contributions.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURE_COLUMNS = [
    "login_frequency",
    "off_hours_ratio",
    "hour_std",
    "unique_devices",
    "unique_servers",
    "new_relationships",
    "failed_login_count",
    "failed_login_ratio",
    "unique_resources",
    "unusual_access_frequency",
    "data_access_volume",
]

FEATURE_LABELS = {
    "login_frequency": "Login / Event Frequency (per day)",
    "off_hours_ratio": "Off-Hours Activity Ratio",
    "hour_std": "Activity Hour Spread",
    "unique_devices": "Unique Devices Used",
    "unique_servers": "Unique Servers Accessed",
    "new_relationships": "New Graph Relationships",
    "failed_login_count": "Failed Login Count",
    "failed_login_ratio": "Failed Login Ratio",
    "unique_resources": "Unique Resources Accessed",
    "unusual_access_frequency": "Sensitive / Rare Access Rate",
    "data_access_volume": "Data Access Volume (MB)",
}

SENSITIVE_RE = "db-|payroll|pii|customer|secret|kms|ledger|wire|iam|auth-store|hr-records|contracts"


def extract_account_features(
    df: pd.DataFrame,
    new_rel_map: Optional[Dict[str, int]] = None,
    rare_resources: Optional[set] = None,
) -> pd.DataFrame:
    """Extract behavioural feature matrix indexed by user_id."""
    new_rel_map = new_rel_map or {}
    span_days = max(
        0.5,
        (df["timestamp"].max() - df["timestamp"].min()).total_seconds() / 86400.0,
    )

    if rare_resources is None:
        res_counts = df["resource_accessed"].value_counts()
        threshold = max(2, int(np.percentile(res_counts.values, 25))) if len(res_counts) > 0 else 2
        rare_resources = set(res_counts[res_counts <= threshold].index)

    rows: List[Dict[str, Any]] = []
    for user_id, grp in df.groupby("user_id"):
        uid = str(user_id)
        total_events = len(grp)
        logins = grp[grp["activity_type"].str.contains("login", case=False, na=False)]
        login_freq = len(logins) / span_days if len(logins) > 0 else total_events / span_days
        failed_count = int((grp["login_status"] == "failed").sum())
        failed_ratio = failed_count / max(1, len(logins) if len(logins) > 0 else total_events)
        off_hours_ratio = float(grp["is_off_hours"].mean())
        hour_std = float(grp["hour"].std()) if total_events > 1 else 0.0

        sens_mask = grp["resource_accessed"].str.lower().str.contains(SENSITIVE_RE, regex=True, na=False)
        rare_mask = grp["resource_accessed"].isin(rare_resources)
        export_mask = grp["activity_type"].str.contains("export|download", case=False, na=False)
        unusual_access_freq = float((sens_mask | rare_mask | export_mask).sum()) / span_days

        rows.append(
            {
                "user_id": uid,
                "event_count": int(total_events),
                "login_frequency": round(float(login_freq), 4),
                "off_hours_ratio": round(off_hours_ratio, 4),
                "hour_std": round(float(0.0 if np.isnan(hour_std) else hour_std), 4),
                "unique_devices": int(grp["device_id"].nunique()),
                "unique_servers": int(grp["server_id"].nunique()),
                "new_relationships": int(new_rel_map.get(uid, 0)),
                "failed_login_count": failed_count,
                "failed_login_ratio": round(float(failed_ratio), 4),
                "unique_resources": int(grp["resource_accessed"].nunique()),
                "unusual_access_frequency": round(float(unusual_access_freq), 4),
                "data_access_volume": round(float(grp["data_volume_mb"].sum()) / span_days, 4),
            }
        )

    feat_df = pd.DataFrame(rows).set_index("user_id")
    return feat_df


def run_isolation_forest(
    eval_df: pd.DataFrame,
    baseline_df: Optional[pd.DataFrame] = None,
    new_rel_map: Optional[Dict[str, int]] = None,
    contamination: float = 0.08,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Train Isolation Forest on normal baseline data and score evaluation accounts."""
    has_baseline = baseline_df is not None and len(baseline_df) >= 15

    # Determine rare resources from baseline (or eval) so feature definition is consistent
    ref_df = baseline_df if has_baseline else eval_df
    res_counts = ref_df["resource_accessed"].value_counts()
    rare_thresh = max(2, int(np.percentile(res_counts.values, 25))) if len(res_counts) > 0 else 2
    rare_resources = set(res_counts[res_counts <= rare_thresh].index)

    eval_features = extract_account_features(eval_df, new_rel_map=new_rel_map, rare_resources=rare_resources)

    if has_baseline:
        # Baseline has 0 new relationships by definition
        train_features = extract_account_features(baseline_df, new_rel_map={}, rare_resources=rare_resources)
        fit_mode = "baseline_normal"
    else:
        train_features = eval_features.copy()
        fit_mode = "self_unsupervised"

    n_samples = len(train_features)
    small_dataset_fallback = n_samples < 10

    X_train = train_features[FEATURE_COLUMNS].fillna(0.0).values.astype(float)
    X_eval = eval_features[FEATURE_COLUMNS].fillna(0.0).values.astype(float)

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_eval_s = scaler.transform(X_eval)

    # Compute training distribution stats for transparent feature contribution explanations
    train_means = train_features[FEATURE_COLUMNS].mean()
    train_stds = train_features[FEATURE_COLUMNS].std().replace(0, 1.0).fillna(1.0)
    # Guard ultra-small stds (e.g. baseline new_relationships is all 0)
    # Use a principled floor of 0.5 for counts/ratios where variance is 0
    for col in FEATURE_COLUMNS:
        if train_stds[col] < 1e-4:
            train_stds[col] = 0.5 if col in ("new_relationships", "failed_login_count", "unique_devices") else 0.15

    if small_dataset_fallback:
        # Graceful fallback for tiny CSV uploads: distance-based z-score anomaly
        z_eval = np.abs((eval_features[FEATURE_COLUMNS] - train_means) / train_stds).values
        raw_scores = np.mean(np.clip(z_eval, 0, 6), axis=1)
        anomaly_scores = np.clip((raw_scores / 3.0) * 100.0, 0.0, 100.0)
        model_info = {
            "algorithm": "Z-Score Fallback (small dataset < 10 accounts)",
            "fit_mode": fit_mode,
            "n_train_accounts": int(n_samples),
            "n_eval_accounts": int(len(eval_features)),
            "contamination": None,
            "small_dataset_fallback": True,
        }
        raw_decision_scores = -raw_scores
    else:
        safe_contamination = float(np.clip(contamination, 0.02, 0.25)) if not has_baseline else float(np.clip(0.05, 0.02, 0.15))
        model = IsolationForest(
            n_estimators=200,
            max_samples=min(256, n_samples),
            contamination=safe_contamination,
            random_state=random_state,
            n_jobs=1,
        )
        model.fit(X_train_s)

        # Higher decision_function = more normal; negate so higher = more anomalous
        train_anom_raw = -model.decision_function(X_train_s)
        eval_anom_raw = -model.decision_function(X_eval_s)
        raw_decision_scores = model.decision_function(X_eval_s)

        # Calibrate to 0-100 using baseline robust percentiles (median -> ~16, p95 -> ~38, extreme -> 85-98)
        med = float(np.median(train_anom_raw))
        p95 = float(np.percentile(train_anom_raw, 95))
        spread = max(0.05, p95 - med)
        normalized = 16.0 + ((eval_anom_raw - med) / spread) * 22.0
        # Blend gently with top feature z-deviations so true multi-feature outliers stand out sharply
        z_matrix = (eval_features[FEATURE_COLUMNS] - train_means) / train_stds
        pos_z_peak = np.sort(np.clip(z_matrix.values, 0.0, 9.0), axis=1)[:, -3:].mean(axis=1)
        z_boost = np.clip((pos_z_peak - 2.2) * 8.5, 0.0, 32.0)
        anomaly_scores = np.clip(normalized + z_boost, 0.0, 99.0)

        model_info = {
            "algorithm": "IsolationForest (scikit-learn)",
            "fit_mode": fit_mode,
            "n_estimators": 200,
            "n_train_accounts": int(n_samples),
            "n_eval_accounts": int(len(eval_features)),
            "contamination": safe_contamination,
            "features_used": FEATURE_COLUMNS,
            "small_dataset_fallback": False,
        }

    # Build per-account output with top contributing features
    account_results: Dict[str, Dict[str, Any]] = {}
    for idx, (uid, row) in enumerate(eval_features.iterrows()):
        score = round(float(anomaly_scores[idx]), 2)
        contributions: List[Dict[str, Any]] = []
        for col in FEATURE_COLUMNS:
            val = float(row[col])
            mean_val = float(train_means[col])
            std_val = float(train_stds[col])
            z = (val - mean_val) / std_val
            if z > 0.65:  # Only surface elevated deviations as anomaly drivers
                contributions.append(
                    {
                        "feature": col,
                        "label": FEATURE_LABELS[col],
                        "value": round(val, 3),
                        "baseline_mean": round(mean_val, 3),
                        "z_score": round(float(z), 2),
                        "contribution_pct": 0.0,
                    }
                )
        contributions.sort(key=lambda x: x["z_score"], reverse=True)
        total_z = sum(c["z_score"] for c in contributions) or 1.0
        for c in contributions:
            c["contribution_pct"] = round(100.0 * c["z_score"] / total_z, 1)

        behavioral_reasons: List[str] = []
        for c in contributions[:4]:
            if c["z_score"] >= 1.5:
                behavioral_reasons.append(
                    f"{c['label']} is elevated ({c['value']:.2f} vs baseline avg {c['baseline_mean']:.2f}, +{c['z_score']:.1f}σ)."
                )

        account_results[str(uid)] = {
            "ml_score": score,
            "raw_decision_score": round(float(raw_decision_scores[idx]), 4),
            "is_if_outlier": bool(score >= 55.0),
            "features": {col: round(float(row[col]), 3) for col in FEATURE_COLUMNS},
            "top_contributions": contributions[:6],
            "reasons": behavioral_reasons,
        }

    return {
        "account_results": account_results,
        "feature_matrix": eval_features.reset_index().to_dict(orient="records"),
        "model_info": model_info,
    }
