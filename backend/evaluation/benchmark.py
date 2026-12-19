"""Honest comparative model evaluation against separated ground-truth labels.

Evaluates three detection strategies on the exact same labelled account set:
  1. Rule-based baseline (static thresholds).
  2. Isolation Forest only (behavioural anomaly score A).
  3. Combined Graph + ML + Temporal (CyberGraph score R).

Reports REAL measured Precision, Recall, F1, False Positive Rate, and Confusion
Matrix. Never fabricates results or forces the combined model to win.
"""

from __future__ import annotations

from typing import Any, Dict, List

import pandas as pd

from backend.config import RiskConfig

SENSITIVE_RE = "db-|payroll|pii|customer|secret|kms|ledger|wire|iam|auth-store|hr-records|contracts"


def _compute_metrics(y_true: List[int], y_pred: List[int]) -> Dict[str, Any]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / max(1, len(y_true))

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "predicted_positives": tp + fp,
        "actual_positives": tp + fn,
    }


def evaluate_models(
    eval_df: pd.DataFrame,
    ground_truth_accounts: Dict[str, Dict[str, Any]],
    account_ml: Dict[str, Dict[str, Any]],
    account_risks: Dict[str, Dict[str, Any]],
    config: RiskConfig,
) -> Dict[str, Any]:
    """Compare rule-based, Isolation Forest only, and combined CyberGraph detection."""
    users = sorted(account_risks.keys())
    y_true = [int(ground_truth_accounts.get(u, {}).get("is_anomaly", 0)) for u in users]

    # 1. Simple Rule-Based Baseline (classic static SIEM rules)
    rule_preds: List[int] = []
    rule_triggered_users: List[str] = []
    grouped = {str(u): g for u, g in eval_df.groupby("user_id")}
    for u in users:
        g = grouped.get(u)
        if g is None or g.empty:
            rule_preds.append(0)
            continue
        failed_cnt = int((g["login_status"] == "failed").sum())
        off_hours_ratio = float(g["is_off_hours"].mean())
        unique_devs = int(g["device_id"].nunique())
        ext_cnt = int(
            (~g["source_ip"].astype(str).str.startswith(("10.", "172.16.", "192.168.", "127."))).sum()
        )
        is_hit = (failed_cnt >= 3) or (off_hours_ratio >= 0.30) or (unique_devs >= 4) or (ext_cnt >= 2)
        rule_preds.append(1 if is_hit else 0)
        if is_hit:
            rule_triggered_users.append(u)

    # 2. Isolation Forest Only
    if_thresh = float(config.ml_only_threshold)
    if_preds = [1 if account_ml.get(u, {}).get("ml_score", 0.0) >= if_thresh else 0 for u in users]

    # 3. Combined Graph + ML + Temporal (CyberGraph)
    comb_preds = [1 if account_risks.get(u, {}).get("is_flagged", False) else 0 for u in users]

    rule_metrics = _compute_metrics(y_true, rule_preds)
    if_metrics = _compute_metrics(y_true, if_preds)
    comb_metrics = _compute_metrics(y_true, comb_preds)

    # Per-scenario recall audit (shows which simulated scenarios each detector caught)
    scenario_breakdown: Dict[str, Dict[str, Any]] = {}
    for idx, u in enumerate(users):
        gt = ground_truth_accounts.get(u, {})
        if int(gt.get("is_anomaly", 0)) == 1:
            sc = gt.get("scenario", "anomaly")
            if sc not in scenario_breakdown:
                scenario_breakdown[sc] = {"total": 0, "rule_caught": 0, "if_caught": 0, "combined_caught": 0}
            scenario_breakdown[sc]["total"] += 1
            scenario_breakdown[sc]["rule_caught"] += rule_preds[idx]
            scenario_breakdown[sc]["if_caught"] += if_preds[idx]
            scenario_breakdown[sc]["combined_caught"] += comb_preds[idx]

    return {
        "evaluation_unit": "account-level",
        "total_accounts_evaluated": len(users),
        "actual_anomalous_accounts": sum(y_true),
        "actual_normal_accounts": len(y_true) - sum(y_true),
        "is_simulated_benchmark": True,
        "models": [
            {
                "id": "rule_based",
                "name": "Rule-Based Baseline",
                "description": "Static thresholds: failed logins ≥ 3, off-hours ≥ 30%, unique devices ≥ 4, or external IP ≥ 2.",
                "threshold": "Static multi-rule OR",
                **rule_metrics,
            },
            {
                "id": "isolation_forest",
                "name": "Isolation Forest Only",
                "description": "Scikit-learn Isolation Forest behavioural score (A) trained on normal baseline only.",
                "threshold": f"A ≥ {if_thresh:.1f}",
                **if_metrics,
            },
            {
                "id": "cybergraph_combined",
                "name": "CyberGraph (Graph + ML + Temporal)",
                "description": "Combined risk score R = αA + βG + γT with multi-signal corroboration.",
                "threshold": f"R ≥ {config.alert_threshold:.1f} (≥2 signals or R ≥ 65)",
                **comb_metrics,
            },
        ],
        "scenario_breakdown": scenario_breakdown,
        "disclaimer": (
            "Measured live on the simulated dataset with ground-truth labels strictly separated from "
            "training and detection features. Synthetic benchmark results illustrate prototype behaviour "
            "and do NOT establish real-world detection effectiveness."
        ),
    }
