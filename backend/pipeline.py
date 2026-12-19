"""End-to-end CyberGraph analysis pipeline orchestrator."""

from __future__ import annotations

import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import pandas as pd

from backend.alert_generation.generator import generate_explainable_alerts
from backend.config import RiskConfig, SyntheticConfig
from backend.data.generator import generate_synthetic_datasets
from backend.database import save_run
from backend.evaluation.benchmark import evaluate_models
from backend.graph_engine.builder import build_and_analyze_graph, serialize_graph_for_ui
from backend.ml_engine.anomaly_detector import run_isolation_forest
from backend.preprocessing.pipeline import validate_and_preprocess_csv
from backend.risk_scoring.scorer import compute_combined_risk_scores
from backend.temporal_analysis.analyzer import analyze_temporal_behaviour
from backend.threat_detection.coordinated import detect_coordinated_threats


def run_full_analysis(
    eval_df_raw: Optional[pd.DataFrame] = None,
    baseline_df_raw: Optional[pd.DataFrame] = None,
    ground_truth_accounts: Optional[Dict[str, Dict[str, Any]]] = None,
    entities: Optional[Dict[str, Any]] = None,
    source_type: str = "synthetic",
    dataset_name: str = "Simulated Enterprise Dataset",
    is_simulated: bool = True,
    risk_config: Optional[RiskConfig] = None,
    synthetic_config: Optional[SyntheticConfig] = None,
) -> Dict[str, Any]:
    """Execute all 10 stages of the CyberGraph detection pipeline and persist to SQLite."""
    cfg = risk_config or RiskConfig()
    stages: List[Dict[str, Any]] = []
    run_id = f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    created_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    def mark_stage(name: str, detail: str, t_start: float) -> None:
        stages.append(
            {
                "stage": name,
                "status": "completed",
                "duration_ms": int((time.perf_counter() - t_start) * 1000),
                "detail": detail,
            }
        )

    # Stage 1: Load or generate dataset
    t0 = time.perf_counter()
    if eval_df_raw is None:
        syn = generate_synthetic_datasets(synthetic_config or SyntheticConfig())
        baseline_df_raw = syn["normal_df"]
        eval_df_raw = syn["eval_df"]
        ground_truth_accounts = syn["ground_truth_accounts"]
        entities = syn["entities"]
        is_simulated = True
        dataset_name = f"Simulated Enterprise ({len(entities['employees'])} users, seed={(synthetic_config or SyntheticConfig()).seed})"
        mark_stage(
            "Load / Generate Security Events",
            f"Generated {len(baseline_df_raw)} baseline + {len(eval_df_raw)} evaluation simulated events (labels separated).",
            t0,
        )
    else:
        mark_stage(
            "Load / Generate Security Events",
            f"Loaded {len(eval_df_raw)} events from '{dataset_name}'.",
            t0,
        )

    # Stage 2: Validate & preprocess
    t0 = time.perf_counter()
    eval_df, quality_report, preview_rows = validate_and_preprocess_csv(
        df_input=eval_df_raw,
        source_name=dataset_name,
        strip_labels=True,
    )
    baseline_df = None
    if baseline_df_raw is not None and len(baseline_df_raw) > 0:
        baseline_df, _, _ = validate_and_preprocess_csv(
            df_input=baseline_df_raw,
            source_name="baseline_normal",
            strip_labels=True,
        )
    mark_stage(
        "Validate & Preprocess Logs",
        f"{quality_report['valid_rows']} valid events ({quality_report['duplicates_removed']} dupes, {quality_report['invalid_timestamps_dropped']} bad timestamps removed).",
        t0,
    )

    # Stage 3 & 4: Build graph & calculate graph features
    t0 = time.perf_counter()
    graph_result = build_and_analyze_graph(eval_df, baseline_df=baseline_df, entities=entities)
    g_stats = graph_result["stats"]
    mark_stage(
        "Construct Graph & Compute Features",
        f"Built G=({g_stats['total_nodes']} nodes, {g_stats['total_edges']} edges), {g_stats['communities_detected']} communities, {g_stats['new_relationships_count']} new relationships.",
        t0,
    )

    # Stage 5: Run Isolation Forest ML anomaly detection
    t0 = time.perf_counter()
    new_rel_map = {
        uid: info["new_relationships"]
        for uid, info in graph_result["account_metrics"].items()
    }
    ml_output = run_isolation_forest(
        eval_df=eval_df,
        baseline_df=baseline_df,
        new_rel_map=new_rel_map,
    )
    if_outliers = sum(1 for v in ml_output["account_results"].values() if v["is_if_outlier"])
    mark_stage(
        "Run Isolation Forest Anomaly Detection",
        f"Scored {len(ml_output['account_results'])} accounts via {ml_output['model_info']['algorithm']} ({if_outliers} high-scoring outliers).",
        t0,
    )

    # Stage 6: Temporal behaviour analysis
    t0 = time.perf_counter()
    temporal_output = analyze_temporal_behaviour(
        eval_df=eval_df,
        baseline_df=baseline_df,
        window_minutes=cfg.temporal_window_minutes,
    )
    mark_stage(
        "Perform Temporal Analysis",
        f"Scanned {cfg.temporal_window_minutes}-min windows; flagged {len(temporal_output['flagged_windows'])} high-activity windows.",
        t0,
    )

    # Stage 7: Combined risk scoring (needed to weight coordinated threat clustering)
    t0 = time.perf_counter()
    account_risks = compute_combined_risk_scores(
        ml_results=ml_output["account_results"],
        graph_metrics=graph_result["account_metrics"],
        temporal_results=temporal_output["account_temporal"],
        config=cfg,
    )
    mark_stage(
        "Calculate Combined Risk Scores",
        f"Computed R = {cfg.normalized_weights()['alpha']:.2f}A + {cfg.normalized_weights()['beta']:.2f}G + {cfg.normalized_weights()['gamma']:.2f}T across {len(account_risks)} accounts.",
        t0,
    )

    # Stage 8: Coordinated threat detection
    t0 = time.perf_counter()
    coord_output = detect_coordinated_threats(
        eval_df=eval_df,
        graph_result=graph_result,
        account_risks=account_risks,
        account_ml=ml_output["account_results"],
        account_temporal=temporal_output["account_temporal"],
        window_minutes=cfg.coordinated_window_minutes,
    )
    mark_stage(
        "Identify Coordinated Threat Clusters",
        f"Detected {len(coord_output['clusters'])} correlated multi-entity cluster(s) and {len(coord_output['suspicious_event_ids'])} suspicious events.",
        t0,
    )

    # Stage 9: Generate explainable alerts
    t0 = time.perf_counter()
    alerts = generate_explainable_alerts(
        eval_df=eval_df,
        clusters=coord_output["clusters"],
        account_risks=account_risks,
        account_ml=ml_output["account_results"],
        account_graph=graph_result["account_metrics"],
        account_temporal=temporal_output["account_temporal"],
        config=cfg,
        is_simulated=is_simulated,
    )
    mark_stage(
        "Generate Explainable Alerts",
        f"Created {len(alerts)} investigation alert(s) with attack paths and evidence.",
        t0,
    )

    # Stage 10: Model evaluation (ONLY when separated ground truth exists)
    evaluation = None
    if ground_truth_accounts:
        t0 = time.perf_counter()
        evaluation = evaluate_models(
            eval_df=eval_df,
            ground_truth_accounts=ground_truth_accounts,
            account_ml=ml_output["account_results"],
            account_risks=account_risks,
            config=cfg,
        )
        mark_stage(
            "Evaluate Detection Models",
            f"Benchmarked Rule-Based, Isolation Forest, and CyberGraph on {evaluation['total_accounts_evaluated']} labelled accounts.",
            t0,
        )

    # Build rich accounts list for Analytics & inspection
    emp_meta = {e["user_id"]: e for e in (entities or {}).get("employees", [])}
    accounts_list: List[Dict[str, Any]] = []
    for uid, risk in account_risks.items():
        ml_i = ml_output["account_results"].get(uid, {})
        gr_i = graph_result["account_metrics"].get(uid, {})
        tm_i = temporal_output["account_temporal"].get(uid, {})
        em = emp_meta.get(uid, {})
        accounts_list.append(
            {
                "user_id": uid,
                "name": em.get("name", uid),
                "department": em.get("department", "Unknown"),
                "role": em.get("role", "Employee"),
                **risk,
                "new_relationships": gr_i.get("new_relationships", 0),
                "degree_centrality": gr_i.get("degree_centrality", 0.0),
                "betweenness_centrality": gr_i.get("betweenness_centrality", 0.0),
                "off_hours_count": tm_i.get("off_hours_count", 0),
                "failed_login_count": int(ml_i.get("features", {}).get("failed_login_count", 0)),
                "data_access_volume": round(float(ml_i.get("features", {}).get("data_access_volume", 0.0)), 1),
                "top_contributions": ml_i.get("top_contributions", [])[:4],
                "external_ips": gr_i.get("external_ips", []),
                "new_devices": gr_i.get("new_devices", []),
            }
        )
    accounts_list.sort(key=lambda a: a["risk_score"], reverse=True)

    # Serialize graph for Cytoscape.js
    graph_ui = serialize_graph_for_ui(
        graph_result=graph_result,
        account_risks=account_risks,
        flagged_entities=coord_output["flagged_entities"],
        attack_path_edges=coord_output["attack_path_edges"],
        max_nodes=165,
    )

    # Risk & anomaly distributions for charts
    risk_cat_counts = Counter(a["risk_category"] for a in accounts_list)
    risk_bins = [
        {"range": "0–20", "count": sum(1 for a in accounts_list if 0 <= a["risk_score"] < 20)},
        {"range": "20–40", "count": sum(1 for a in accounts_list if 20 <= a["risk_score"] < 40)},
        {"range": "40–60", "count": sum(1 for a in accounts_list if 40 <= a["risk_score"] < 60)},
        {"range": "60–80", "count": sum(1 for a in accounts_list if 60 <= a["risk_score"] < 80)},
        {"range": "80–100", "count": sum(1 for a in accounts_list if 80 <= a["risk_score"] <= 100)},
    ]
    anomaly_bins = [
        {"range": "0–20", "count": sum(1 for a in accounts_list if 0 <= a["behavioral_score"] < 20)},
        {"range": "20–40", "count": sum(1 for a in accounts_list if 20 <= a["behavioral_score"] < 40)},
        {"range": "40–60", "count": sum(1 for a in accounts_list if 40 <= a["behavioral_score"] < 60)},
        {"range": "60–80", "count": sum(1 for a in accounts_list if 60 <= a["behavioral_score"] < 80)},
        {"range": "80–100", "count": sum(1 for a in accounts_list if 80 <= a["behavioral_score"] <= 100)},
    ]

    # Server access patterns
    srv_grp = eval_df.groupby("server_id").agg(
        access_count=("event_id", "count"),
        unique_users=("user_id", "nunique"),
        failed_logins=("login_status", lambda s: int((s == "failed").sum())),
        off_hours_count=("is_off_hours", "sum"),
        volume_mb=("data_volume_mb", "sum"),
    ).reset_index()
    srv_grp = srv_grp.sort_values("access_count", ascending=False).head(15)
    server_patterns = [
        {
            "server_id": str(r["server_id"]),
            "access_count": int(r["access_count"]),
            "unique_users": int(r["unique_users"]),
            "failed_logins": int(r["failed_logins"]),
            "off_hours_count": int(r["off_hours_count"]),
            "volume_mb": round(float(r["volume_mb"]), 1),
        }
        for _, r in srv_grp.iterrows()
    ]

    # Summary KPIs (all derived strictly from real computed outputs)
    suspicious_event_count = max(
        len(coord_output["suspicious_event_ids"]),
        int(
            (
                (eval_df["login_status"] == "failed")
                | (eval_df["is_off_hours"] == 1)
                | (~eval_df["source_ip"].astype(str).str.startswith(("10.", "172.16.", "192.168.", "127.")))
            ).sum()
        ),
    )

    summary = {
        "monitored_accounts": int(eval_df["user_id"].nunique()),
        "total_devices": int(eval_df["device_id"].nunique()),
        "total_servers": int(eval_df["server_id"].nunique()),
        "events_analyzed": int(len(eval_df)),
        "baseline_events": int(len(baseline_df)) if baseline_df is not None else 0,
        "suspicious_events": int(suspicious_event_count),
        "correlated_suspicious_events": int(len(coord_output["suspicious_event_ids"])),
        "active_investigations": int(len(alerts)),
        "coordinated_clusters": int(len(coord_output["clusters"])),
        "new_relationships": int(g_stats["new_relationships_count"]),
        "high_or_critical_alerts": int(sum(1 for a in alerts if a["risk_category"] in ("High", "Critical"))),
        "risk_category_counts": {
            "Low": int(risk_cat_counts.get("Low", 0)),
            "Medium": int(risk_cat_counts.get("Medium", 0)),
            "High": int(risk_cat_counts.get("High", 0)),
            "Critical": int(risk_cat_counts.get("Critical", 0)),
        },
        "ml_model": ml_output["model_info"],
        "graph_stats": g_stats,
    }

    analytics = {
        "risk_distribution": risk_bins,
        "anomaly_distribution": anomaly_bins,
        "risk_category_breakdown": [
            {"category": k, "count": int(risk_cat_counts.get(k, 0))}
            for k in ("Low", "Medium", "High", "Critical")
        ],
        "top_unusual_accounts": accounts_list[:15],
        "new_relationships": graph_result["new_relationships"][:30],
        "server_access_patterns": server_patterns,
        "activity_timeline": temporal_output["timeline_series"],
        "flagged_temporal_windows": temporal_output["flagged_windows"][:20],
        "coordinated_clusters_summary": [
            {
                "cluster_id": c["cluster_id"],
                "cluster_score": c["cluster_score"],
                "accounts": c["involved_accounts"],
                "shared_devices": c["shared_devices"],
                "sensitive_resources": c["sensitive_resources"],
                "duration_minutes": c["duration_minutes"],
                "event_count": c["event_count"],
            }
            for c in coord_output["clusters"]
        ],
    }

    run_record = {
        "run_id": run_id,
        "created_at": created_at,
        "source_type": source_type,
        "is_simulated": is_simulated,
        "dataset_name": dataset_name,
        "summary": summary,
        "graph": graph_ui,
        "analytics": analytics,
        "accounts": accounts_list,
        "alerts": alerts,
        "evaluation": evaluation,
        "config": cfg.to_dict(),
        "data_quality": {**quality_report, "preview": preview_rows},
        "stages": stages,
    }

    save_run(run_record)
    return run_record
