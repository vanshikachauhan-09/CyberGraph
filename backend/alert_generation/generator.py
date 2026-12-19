"""Generate explainable, analyst-ready investigation alerts from CyberGraph findings.

Every alert explains WHY it was flagged and frames findings for human
investigation rather than claiming an attack has definitively occurred.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set

import pandas as pd

from backend.config import RiskConfig


def generate_explainable_alerts(
    eval_df: pd.DataFrame,
    clusters: List[Dict[str, Any]],
    account_risks: Dict[str, Dict[str, Any]],
    account_ml: Dict[str, Dict[str, Any]],
    account_graph: Dict[str, Dict[str, Any]],
    account_temporal: Dict[str, Dict[str, Any]],
    config: RiskConfig,
    is_simulated: bool = True,
) -> List[Dict[str, Any]]:
    """Build structured alerts for coordinated threat clusters and unclustered high-risk accounts."""
    alerts: List[Dict[str, Any]] = []
    clustered_accounts: Set[str] = set()
    w = config.normalized_weights()

    # 1. Coordinated multi-entity alerts (highest priority)
    for cl in clusters:
        alert_id = f"CG-{len(alerts)+1:03d}"
        users = cl["involved_accounts"]
        clustered_accounts.update(users)

        behavioral_ev: List[str] = []
        graph_ev: List[str] = list(cl["why_flagged"])
        temporal_ev: List[str] = [
            f"All {cl['event_count']} correlated suspicious events occurred inside a {cl['duration_minutes']}-minute window."
        ]

        for u in users:
            for r in account_ml.get(u, {}).get("reasons", [])[:2]:
                behavioral_ev.append(f"[{u}] {r}")
            for ge in account_graph.get(u, {}).get("evidence", [])[:2]:
                line = f"[{u}] {ge}"
                if line not in graph_ev:
                    graph_ev.append(line)
            for te in account_temporal.get(u, {}).get("evidence", [])[:2]:
                line = f"[{u}] {te}"
                if line not in temporal_ev:
                    temporal_ev.append(line)

        reasons: List[str] = []
        if cl["shared_devices"]:
            reasons.append(f"Multiple accounts pivoted through shared device(s): {', '.join(cl['shared_devices'])}.")
        if cl["external_ips"]:
            reasons.append(f"External source IP(s) observed: {', '.join(cl['external_ips'])}.")
        if cl["sensitive_resources"]:
            reasons.append(f"Sensitive resource(s) accessed: {', '.join(cl['sensitive_resources'][:4])}.")
        reasons.append(f"Correlated multi-account sequence across {cl['duration_minutes']} min ({cl['event_count']} events).")
        if cl["total_volume_mb"] >= 150:
            reasons.append(f"Elevated data access/export volume: {cl['total_volume_mb']:.1f} MB.")

        pivot_label = (
            cl["shared_devices"][0]
            if cl["shared_devices"]
            else (cl["external_ips"][0] if cl["external_ips"] else cl["related_servers"][0])
        )
        target_label = cl["sensitive_resources"][0] if cl["sensitive_resources"] else cl["related_servers"][0]
        title = f"Coordinated Activity via {pivot_label} → {target_label}"

        score = float(cl["cluster_score"])
        category = config.category(score)

        recommendations = [
            f"Verify account ownership and recent MFA/session activity for: {', '.join(users)}.",
            f"Isolate and inspect pivot endpoint(s) for unauthorized tooling or shared credentials: {', '.join(cl['shared_devices'] or cl['involved_devices'][:3])}.",
            f"Review access logs and data egress records on: {', '.join(cl['sensitive_resources'] or cl['related_servers'][:3])}.",
        ]
        if cl["external_ips"]:
            recommendations.append(
                f"Check threat intelligence and firewall logs for external IP(s): {', '.join(cl['external_ips'])}."
            )

        alerts.append(
            {
                "alert_id": alert_id,
                "title": title,
                "alert_type": "coordinated_cluster",
                "cluster_id": cl["cluster_id"],
                "risk_score": round(score, 1),
                "risk_category": category,
                "score_breakdown": {
                    "behavioral": cl["behavioral_score"],
                    "graph": cl["graph_score"],
                    "temporal": cl["temporal_score"],
                    "weights": w,
                    "formula": f"{w['alpha']:.2f}×A + {w['beta']:.2f}×G + {w['gamma']:.2f}×T (with coordination corroboration)",
                },
                "involved_accounts": users,
                "involved_devices": cl["involved_devices"],
                "related_servers": cl["related_servers"],
                "related_ips": cl["related_ips"],
                "related_resources": cl["related_resources"],
                "timestamps": {
                    "first_seen": cl["first_seen"],
                    "last_seen": cl["last_seen"],
                    "duration_minutes": cl["duration_minutes"],
                },
                "suspicious_relationships": cl["suspicious_relationships"],
                "behavioral_anomalies": behavioral_ev[:8],
                "graph_evidence": graph_ev[:8],
                "temporal_evidence": temporal_ev[:8],
                "reasons": reasons[:6],
                "attack_path": cl["attack_path"],
                "timeline": cl["timeline"],
                "recommended_steps": recommendations,
                "status": "New",
                "analyst_notes": "",
                "simulated": is_simulated,
                "note": (
                    "Simulated dataset alert for human analyst triage — not a real-world incident."
                    if is_simulated
                    else "Prioritization alert flagged for human analyst investigation — not confirmed malicious."
                ),
            }
        )

    # 2. High-risk individual account alerts not already covered by a coordinated cluster
    indiv_candidates = [
        (uid, r)
        for uid, r in account_risks.items()
        if uid not in clustered_accounts and r["is_flagged"]
    ]
    indiv_candidates.sort(key=lambda x: x[1]["risk_score"], reverse=True)

    for uid, r in indiv_candidates[:15]:
        alert_id = f"CG-{len(alerts)+1:03d}"
        ml_info = account_ml.get(uid, {})
        gr_info = account_graph.get(uid, {})
        tm_info = account_temporal.get(uid, {})

        u_df = eval_df[eval_df["user_id"] == uid].sort_values("timestamp")
        devices = sorted(u_df["device_id"].astype(str).unique().tolist())
        servers = sorted(u_df["server_id"].astype(str).unique().tolist())
        ips = sorted(u_df["source_ip"].astype(str).unique().tolist())
        resources = sorted(u_df["resource_accessed"].astype(str).unique().tolist())

        # Prioritize anomalous events for the timeline & path
        off_or_sens = u_df[
            (u_df["is_off_hours"] == 1)
            | (u_df["login_status"] == "failed")
            | (u_df["data_volume_mb"] >= 80)
            | (u_df["device_id"].isin(gr_info.get("new_devices", [])))
        ]
        ev_slice = (off_or_sens if len(off_or_sens) >= 2 else u_df).head(25)

        timeline = [
            {
                "event_id": str(row.event_id),
                "timestamp": str(row.timestamp_iso),
                "user_id": str(row.user_id),
                "device_id": str(row.device_id),
                "source_ip": str(row.source_ip),
                "server_id": str(row.server_id),
                "resource_accessed": str(row.resource_accessed),
                "activity_type": str(row.activity_type),
                "login_status": str(row.login_status),
                "data_volume_mb": round(float(row.data_volume_mb), 2),
                "reasons": [],
            }
            for row in ev_slice.itertuples(index=False)
        ]

        # Build concise individual attack/activity path
        attack_path: List[Dict[str, Any]] = []
        seen_hop = set()
        for t_ev in timeline[:12]:
            for src, st, dst, dt, rel in [
                (t_ev["source_ip"], "ip", t_ev["user_id"], "account", "originated_access"),
                (t_ev["user_id"], "account", t_ev["device_id"], "device", "logged_into"),
                (t_ev["device_id"], "device", t_ev["server_id"], "server", "connected_to"),
                (t_ev["server_id"], "server", t_ev["resource_accessed"], "database", "accessed"),
            ]:
                if (src, dst, rel) not in seen_hop and len(attack_path) < 10:
                    seen_hop.add((src, dst, rel))
                    attack_path.append(
                        {
                            "step": len(attack_path) + 1,
                            "source": src,
                            "source_type": st,
                            "target": dst,
                            "target_type": dt,
                            "relationship": rel,
                            "timestamp": t_ev["timestamp"],
                            "activity": t_ev["activity_type"],
                            "status": t_ev["login_status"],
                            "volume_mb": t_ev["data_volume_mb"],
                            "note": f"{t_ev['activity_type']} ({t_ev['login_status']})",
                        }
                    )

        first_seen = timeline[0]["timestamp"] if timeline else u_df["timestamp_iso"].iloc[0]
        last_seen = timeline[-1]["timestamp"] if timeline else u_df["timestamp_iso"].iloc[-1]
        dur = max(
            1,
            int((ev_slice["timestamp"].max() - ev_slice["timestamp"].min()).total_seconds() / 60),
        ) if len(ev_slice) > 1 else 1

        reasons = (
            gr_info.get("evidence", [])[:2]
            + ml_info.get("reasons", [])[:2]
            + tm_info.get("evidence", [])[:2]
        )
        if not reasons:
            reasons = [f"Combined anomaly score ({r['risk_score']:.1f}/100) exceeded alert threshold."]

        target_hint = gr_info.get("sensitive_targets", [])
        title = (
            f"Unusual Account Activity: {uid} → {target_hint[0]}"
            if target_hint
            else f"Anomalous Account Behaviour: {uid}"
        )

        alerts.append(
            {
                "alert_id": alert_id,
                "title": title,
                "alert_type": "individual_anomaly",
                "cluster_id": None,
                "risk_score": round(float(r["risk_score"]), 1),
                "risk_category": r["risk_category"],
                "score_breakdown": {
                    "behavioral": r["behavioral_score"],
                    "graph": r["graph_score"],
                    "temporal": r["temporal_score"],
                    "weights": w,
                    "formula": f"{w['alpha']:.2f}×A + {w['beta']:.2f}×G + {w['gamma']:.2f}×T",
                },
                "involved_accounts": [uid],
                "involved_devices": devices[:8],
                "related_servers": servers[:8],
                "related_ips": ips[:8],
                "related_resources": resources[:8],
                "timestamps": {
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "duration_minutes": dur,
                },
                "suspicious_relationships": gr_info.get("suspicious_edges", [])[:10],
                "behavioral_anomalies": ml_info.get("reasons", [])[:6],
                "graph_evidence": gr_info.get("evidence", [])[:6],
                "temporal_evidence": tm_info.get("evidence", [])[:6],
                "reasons": reasons[:6],
                "attack_path": attack_path,
                "timeline": timeline,
                "recommended_steps": [
                    f"Verify account ownership and confirm whether recent activity was authorized for {uid}.",
                    f"Investigate unfamiliar or recently used device(s): {', '.join(gr_info.get('new_devices') or devices[:2])}.",
                    f"Review server and sensitive resource access logs for: {', '.join(target_hint or servers[:2])}.",
                ],
                "status": "New",
                "analyst_notes": "",
                "simulated": is_simulated,
                "note": (
                    "Simulated dataset alert for human analyst triage — not a real-world incident."
                    if is_simulated
                    else "Prioritization alert flagged for human analyst investigation — not confirmed malicious."
                ),
            }
        )

    alerts.sort(key=lambda a: (0 if a["alert_type"] == "coordinated_cluster" else 1, -a["risk_score"]))
    for idx, alert in enumerate(alerts, start=1):
        alert["alert_id"] = f"CG-{idx:03d}"

    return alerts
