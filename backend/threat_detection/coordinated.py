"""Coordinated cyber threat cluster detection engine.

Combines:
  1. Per-account anomaly scores (ML + Graph + Temporal).
  2. Suspicious / novel graph relationships (shared unfamiliar devices, external IPs, sensitive servers).
  3. Temporal proximity (events connected across accounts/devices/servers within a short time window).

Does NOT classify every graph community as an attack. Requires multi-signal
evidence corroboration before surfacing a coordinated threat cluster.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

import networkx as nx
import pandas as pd

SENSITIVE_RE = "db-|payroll|pii|customer|secret|kms|ledger|wire|iam|auth-store|hr-records|contracts"


def _is_external(ip: str) -> bool:
    s = str(ip).strip()
    if not s or s == "0.0.0.0":
        return False
    return not (s.startswith("10.") or s.startswith("172.16.") or s.startswith("192.168.") or s.startswith("127."))


def detect_coordinated_threats(
    eval_df: pd.DataFrame,
    graph_result: Dict[str, Any],
    account_risks: Dict[str, Dict[str, Any]],
    account_ml: Dict[str, Dict[str, Any]],
    account_temporal: Dict[str, Dict[str, Any]],
    window_minutes: int = 45,
) -> Dict[str, Any]:
    """Identify connected suspicious multi-entity clusters and reconstruct possible attack paths."""
    G: nx.DiGraph = graph_result["graph"]
    acct_graph = graph_result["account_metrics"]

    # 1. Identify suspicious candidate events based on combined signals (NOT ground-truth labels)
    # Collect novel edges from graph engine
    novel_user_dev: Set[Tuple[str, str]] = set()
    novel_user_res: Set[Tuple[str, str]] = set()
    suspicious_edges: Set[Tuple[str, str]] = set()
    for u, v, ed in G.edges(data=True):
        if ed.get("is_new") or ed.get("suspicious_score", 0) >= 35:
            ru, rv = G.nodes[u]["raw_id"], G.nodes[v]["raw_id"]
            suspicious_edges.add((ru, rv))
            if u.startswith("account:") and v.startswith("device:") and ed.get("is_new"):
                novel_user_dev.add((ru, rv))
            if u.startswith("account:") and (v.startswith("database:") or v.startswith("server:")) and ed.get("is_new"):
                novel_user_res.add((ru, rv))

    candidate_events: List[Dict[str, Any]] = []
    for row in eval_df.itertuples(index=False):
        uid = str(row.user_id)
        did = str(row.device_id)
        sip = str(row.source_ip)
        srv = str(row.server_id)
        res = str(row.resource_accessed)
        act = str(row.activity_type)
        status = str(row.login_status)
        vol = float(getattr(row, "data_volume_mb", 0.0) or 0.0)
        off_h = int(getattr(row, "is_off_hours", 0))

        u_risk = float(account_risks.get(uid, {}).get("risk_score", 0.0))
        u_ml = float(account_ml.get(uid, {}).get("ml_score", 0.0))
        u_temp = float(account_temporal.get(uid, {}).get("temporal_score", 0.0))
        is_sens = any(k in res.lower() for k in ("db-", "payroll", "pii", "customer", "secret", "kms", "ledger", "wire", "iam", "auth-store")) or (
            f"server:{srv}" in G and bool(G.nodes[f"server:{srv}"].get("is_sensitive", False))
        )
        is_ext = _is_external(sip)
        is_new_dev = (uid, did) in novel_user_dev
        is_new_target = (uid, res) in novel_user_res or (uid, srv) in novel_user_res
        is_export = ("export" in act.lower()) or (vol >= 120.0)

        ev_score = 0.0
        ev_reasons: List[str] = []
        if is_new_dev:
            ev_score += 24
            ev_reasons.append(f"unfamiliar device {did}")
        if is_ext:
            ev_score += 25
            ev_reasons.append(f"external IP {sip}")
        if is_sens and (is_new_target or off_h or is_export or is_new_dev):
            ev_score += 22
            ev_reasons.append(f"sensitive resource {res}")
        if off_h:
            ev_score += 12
            ev_reasons.append("off-hours activity")
        if status == "failed":
            ev_score += 12
            ev_reasons.append("failed login")
        if is_export:
            ev_score += 18
            ev_reasons.append(f"high-volume {act} ({vol:.1f} MB)")
        if u_risk >= 46 or u_ml >= 55 or u_temp >= 48:
            ev_score += 16

        # Require meaningful per-event suspicion to enter the correlation graph
        if ev_score >= 38:
            candidate_events.append(
                {
                    "event_id": str(row.event_id),
                    "timestamp": row.timestamp,
                    "timestamp_iso": str(row.timestamp_iso),
                    "user_id": uid,
                    "device_id": did,
                    "source_ip": sip,
                    "server_id": srv,
                    "resource_accessed": res,
                    "activity_type": act,
                    "login_status": status,
                    "data_volume_mb": round(vol, 2),
                    "is_off_hours": bool(off_h),
                    "is_external_ip": is_ext,
                    "is_sensitive": is_sens,
                    "is_new_device": is_new_dev,
                    "event_score": round(ev_score, 1),
                    "reasons": ev_reasons,
                }
            )

    if not candidate_events:
        return {"clusters": [], "flagged_entities": set(), "attack_path_edges": set(), "suspicious_event_ids": set()}

    candidate_events.sort(key=lambda e: e["timestamp"])

    # 2. Build temporal-entity correlation graph over candidate suspicious events
    # Link two candidate events if they occur within window_minutes AND share a pivot entity
    # (same device, same external IP, same user, or same sensitive server)
    E_corr = nx.Graph()
    for idx, ev in enumerate(candidate_events):
        E_corr.add_node(idx)

    max_delta_sec = max(60, int(window_minutes) * 60)
    n_cand = len(candidate_events)
    for i in range(n_cand):
        ei = candidate_events[i]
        ti = ei["timestamp"]
        for j in range(i + 1, n_cand):
            ej = candidate_events[j]
            delta = (ej["timestamp"] - ti).total_seconds()
            if delta > max_delta_sec:
                break
            shared_device = ei["device_id"] == ej["device_id"]
            shared_ext_ip = ei["is_external_ip"] and ei["source_ip"] == ej["source_ip"]
            shared_user = ei["user_id"] == ej["user_id"]
            shared_sens_srv = ei["is_sensitive"] and ej["is_sensitive"] and (
                ei["server_id"] == ej["server_id"] or ei["resource_accessed"] == ej["resource_accessed"]
            )
            if shared_device or shared_ext_ip or shared_user or shared_sens_srv:
                E_corr.add_edge(i, j)

    # 3. Extract connected suspicious clusters & enforce multi-signal corroboration
    clusters: List[Dict[str, Any]] = []
    all_flagged_entities: Set[str] = set()
    all_attack_edges: Set[Tuple[str, str]] = set()
    all_suspicious_event_ids: Set[str] = set()

    for comp in nx.connected_components(E_corr):
        evs = sorted((candidate_events[idx] for idx in comp), key=lambda e: e["timestamp"])
        users = sorted({e["user_id"] for e in evs})
        devices = sorted({e["device_id"] for e in evs})
        servers = sorted({e["server_id"] for e in evs})
        ips = sorted({e["source_ip"] for e in evs})
        ext_ips = sorted({e["source_ip"] for e in evs if e["is_external_ip"]})
        resources = sorted({e["resource_accessed"] for e in evs})
        sens_resources = sorted({e["resource_accessed"] for e in evs if e["is_sensitive"]})

        # Coordinated cluster requires >= 2 distinct accounts OR (>= 1 account with >= 3 chained sensitive events across device/server)
        is_multi_account = len(users) >= 2
        if not is_multi_account:
            continue
        if len(evs) < 3:
            continue

        # Identify shared pivot entities connecting multiple accounts
        dev_to_users: Dict[str, Set[str]] = defaultdict(set)
        ip_to_users: Dict[str, Set[str]] = defaultdict(set)
        srv_to_users: Dict[str, Set[str]] = defaultdict(set)
        for e in evs:
            dev_to_users[e["device_id"]].add(e["user_id"])
            if e["is_external_ip"]:
                ip_to_users[e["source_ip"]].add(e["user_id"])
            srv_to_users[e["server_id"]].add(e["user_id"])

        shared_devices = sorted(d for d, us in dev_to_users.items() if len(us) >= 2)
        shared_ips = sorted(ip for ip, us in ip_to_users.items() if len(us) >= 2)
        shared_servers = sorted(s for s, us in srv_to_users.items() if len(us) >= 2)

        # Require at least one concrete pivot entity AND multi-signal corroboration
        if not (shared_devices or shared_ips or shared_servers):
            continue

        avg_behavioral = sum(account_risks.get(u, {}).get("behavioral_score", 0.0) for u in users) / len(users)
        avg_graph = sum(account_risks.get(u, {}).get("graph_score", 0.0) for u in users) / len(users)
        avg_temporal = sum(account_risks.get(u, {}).get("temporal_score", 0.0) for u in users) / len(users)
        avg_risk = sum(account_risks.get(u, {}).get("risk_score", 0.0) for u in users) / len(users)
        peak_risk = max(account_risks.get(u, {}).get("risk_score", 0.0) for u in users)

        # Skip weak benign co-occurrences (e.g., two admins on same monitoring server)
        has_strong_signal = (
            bool(shared_devices and any(e["is_new_device"] for e in evs))
            or bool(ext_ips)
            or (bool(sens_resources) and peak_risk >= 45.0)
        )
        if not has_strong_signal:
            continue

        # Multi-entity coordination boost (scaled cleanly to avoid saturating everything at 100)
        duration_min = max(1, int((evs[-1]["timestamp"] - evs[0]["timestamp"]).total_seconds() / 60))
        coord_bonus = 4.0 if is_multi_account else 0.0
        if shared_devices:
            coord_bonus += 3.0
        if ext_ips:
            coord_bonus += 2.5
        if sens_resources:
            coord_bonus += 2.5
        cluster_score = round(min(97.5, (0.50 * peak_risk + 0.45 * avg_risk) + coord_bonus * 0.5), 2)

        # Reconstruct chronological possible attack path
        attack_path: List[Dict[str, Any]] = []
        path_edges: Set[Tuple[str, str]] = set()
        seen_hops: Set[Tuple[str, str, str]] = set()
        for e in evs:
            hops = [
                (e["user_id"], "account", e["device_id"], "device", "logged_into"),
                (e["device_id"], "device", e["server_id"], "server", "connected_to"),
            ]
            if e["is_external_ip"]:
                hops.insert(0, (e["source_ip"], "ip", e["user_id"], "account", "originated_access"))
            if e["is_sensitive"] or "db-" in e["resource_accessed"].lower():
                hops.append((e["server_id"], "server", e["resource_accessed"], "database", "accessed"))

            for src, src_t, dst, dst_t, rel in hops:
                key = (src, dst, rel)
                if key not in seen_hops and len(attack_path) < 14:
                    seen_hops.add(key)
                    attack_path.append(
                        {
                            "step": len(attack_path) + 1,
                            "source": src,
                            "source_type": src_t,
                            "target": dst,
                            "target_type": dst_t,
                            "relationship": rel,
                            "timestamp": e["timestamp_iso"],
                            "activity": e["activity_type"],
                            "status": e["login_status"],
                            "volume_mb": e["data_volume_mb"],
                            "note": "; ".join(e["reasons"][:3]) if e["reasons"] else rel,
                        }
                    )
                    path_edges.add((src, dst))
                    path_edges.add((f"{src_t}:{src}", f"{dst_t}:{dst}"))
                    all_attack_edges.add((src, dst))
                    all_attack_edges.add((f"{src_t}:{src}", f"{dst_t}:{dst}"))

        # Track flagged entities
        for u in users:
            all_flagged_entities.add(f"account:{u}")
            all_flagged_entities.add(u)
        for d in shared_devices:
            all_flagged_entities.add(f"device:{d}")
            all_flagged_entities.add(d)
        for ip in shared_ips:
            all_flagged_entities.add(f"ip:{ip}")
            all_flagged_entities.add(ip)
        for s in servers:
            if s in shared_servers or any(e["is_sensitive"] and e["server_id"] == s for e in evs):
                all_flagged_entities.add(f"server:{s}")
                all_flagged_entities.add(s)
        for r in sens_resources:
            all_flagged_entities.add(f"database:{r}")
            all_flagged_entities.add(r)
        for e in evs:
            all_suspicious_event_ids.add(e["event_id"])

        # Build clear human explanation for the cluster
        why_parts: List[str] = [
            f"{len(users)} accounts ({', '.join(users[:5])}) exhibited correlated suspicious activity within a {duration_min}-minute window."
        ]
        if shared_devices:
            why_parts.append(f"Shared pivot device(s): {', '.join(shared_devices)}.")
        if shared_ips:
            why_parts.append(f"Shared external source IP(s): {', '.join(shared_ips)}.")
        if sens_resources:
            why_parts.append(f"Targeted sensitive resource(s): {', '.join(sens_resources[:4])}.")

        total_vol = round(sum(e["data_volume_mb"] for e in evs), 2)
        if total_vol >= 150.0:
            why_parts.append(f"Elevated cumulative data movement observed ({total_vol:.1f} MB).")

        timeline = [
            {
                "event_id": e["event_id"],
                "timestamp": e["timestamp_iso"],
                "user_id": e["user_id"],
                "device_id": e["device_id"],
                "source_ip": e["source_ip"],
                "server_id": e["server_id"],
                "resource_accessed": e["resource_accessed"],
                "activity_type": e["activity_type"],
                "login_status": e["login_status"],
                "data_volume_mb": e["data_volume_mb"],
                "reasons": e["reasons"],
            }
            for e in evs[:30]
        ]

        # Collect distinct evidence from member accounts
        suspicious_rels: List[Dict[str, Any]] = []
        seen_rel = set()
        for u in users:
            for se in acct_graph.get(u, {}).get("suspicious_edges", []):
                rkey = (se["source"], se["target"], se["relationship_type"])
                if rkey not in seen_rel:
                    seen_rel.add(rkey)
                    suspicious_rels.append(se)

        clusters.append(
            {
                "cluster_id": f"CL-{len(clusters)+1:03d}",
                "cluster_score": cluster_score,
                "behavioral_score": round(avg_behavioral, 2),
                "graph_score": round(avg_graph, 2),
                "temporal_score": round(avg_temporal, 2),
                "involved_accounts": users,
                "involved_devices": devices,
                "shared_devices": shared_devices,
                "related_servers": servers,
                "shared_servers": shared_servers,
                "related_ips": ips,
                "external_ips": ext_ips,
                "related_resources": resources,
                "sensitive_resources": sens_resources,
                "first_seen": evs[0]["timestamp_iso"],
                "last_seen": evs[-1]["timestamp_iso"],
                "duration_minutes": duration_min,
                "event_count": len(evs),
                "total_volume_mb": total_vol,
                "why_flagged": why_parts,
                "attack_path": attack_path,
                "timeline": timeline,
                "suspicious_relationships": suspicious_rels[:12],
                "member_event_ids": [e["event_id"] for e in evs],
            }
        )

    clusters.sort(key=lambda c: c["cluster_score"], reverse=True)
    # Re-number cleanly after sort
    for idx, c in enumerate(clusters, start=1):
        c["cluster_id"] = f"CL-{idx:03d}"

    return {
        "clusters": clusters,
        "flagged_entities": all_flagged_entities,
        "attack_path_edges": all_attack_edges,
        "suspicious_event_ids": all_suspicious_event_ids,
    }
