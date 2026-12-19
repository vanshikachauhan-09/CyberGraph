"""Combined risk scoring: R = alpha * A + beta * G + gamma * T.

All component scores are normalized to [0, 100] before combination.
Risk scores are prioritization metrics, NOT calibrated probabilities of attack.
"""

from __future__ import annotations

from typing import Any, Dict

from backend.config import RiskConfig


def compute_combined_risk_scores(
    ml_results: Dict[str, Dict[str, Any]],
    graph_metrics: Dict[str, Dict[str, Any]],
    temporal_results: Dict[str, Dict[str, Any]],
    config: RiskConfig,
) -> Dict[str, Dict[str, Any]]:
    """Combine behavioural (A), graph (G), and temporal (T) anomaly scores."""
    w = config.normalized_weights()
    alpha, beta, gamma = w["alpha"], w["beta"], w["gamma"]

    all_users = sorted(set(ml_results.keys()) | set(graph_metrics.keys()) | set(temporal_results.keys()))
    combined: Dict[str, Dict[str, Any]] = {}

    for uid in all_users:
        a_score = max(0.0, min(100.0, float(ml_results.get(uid, {}).get("ml_score", 0.0))))
        g_score = max(0.0, min(100.0, float(graph_metrics.get(uid, {}).get("graph_score", 0.0))))
        t_score = max(0.0, min(100.0, float(temporal_results.get(uid, {}).get("temporal_score", 0.0))))

        raw_r = (alpha * a_score) + (beta * g_score) + (gamma * t_score)
        risk_score = round(max(0.0, min(100.0, raw_r)), 2)
        category = config.category(risk_score)

        # Count how many independent signal families are elevated
        elevated_signals = sum(1 for s in (a_score, g_score, t_score) if s >= 38.0)

        combined[uid] = {
            "user_id": uid,
            "risk_score": risk_score,
            "risk_category": category,
            "behavioral_score": round(a_score, 2),
            "graph_score": round(g_score, 2),
            "temporal_score": round(t_score, 2),
            "weights": w,
            "elevated_signals": elevated_signals,
            "is_flagged": bool(risk_score >= config.alert_threshold and (elevated_signals >= 2 or risk_score >= 65.0)),
            "disclaimer": "Prioritization score (0-100), not a probability of attack.",
        }

    return combined
