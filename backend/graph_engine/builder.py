"""Heterogeneous security graph engine powered by NetworkX.

Constructs G = (V, E) representing:
  Nodes: employee, account, device, ip, server, database
  Edges: logged_into, connected_to, accessed, communicated_with

Computes centrality, connected components, community detection, new
relationship detection against baseline normal traffic, and unusual
connection frequency spikes. Explicitly avoids assuming that high degree
alone implies malicious behaviour.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx
import numpy as np
import pandas as pd

SENSITIVE_KEYWORDS = ("payroll", "pii", "customer", "secret", "kms", "wire", "ledger", "iam", "auth", "hr", "contract", "compensation")


def _is_sensitive_resource(name: str, server_meta: Dict[str, Dict[str, Any]]) -> bool:
    low = str(name).lower()
    if any(k in low for k in SENSITIVE_KEYWORDS):
        return True
    srv = server_meta.get(name)
    return bool(srv and srv.get("is_sensitive", False))


def _is_external_ip(ip: str) -> bool:
    s = str(ip).strip()
    if not s or s == "0.0.0.0":
        return False
    return not (s.startswith("10.") or s.startswith("172.16.") or s.startswith("192.168.") or s.startswith("127."))


def _node_id(entity_type: str, raw_id: str) -> str:
    return f"{entity_type}:{raw_id}"


def build_edge_stats(df: pd.DataFrame) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """Aggregate directed relationships with counts, timestamps, and metadata."""
    stats: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def record(src: str, dst: str, rel: str, ts_iso: str, ev_id: str, status: str, act: str, vol: float) -> None:
        key = (src, dst, rel)
        if key not in stats:
            stats[key] = {
                "count": 0,
                "failed_count": 0,
                "first_seen": ts_iso,
                "last_seen": ts_iso,
                "timestamps": [],
                "event_ids": [],
                "activities": defaultdict(int),
                "total_volume_mb": 0.0,
            }
        entry = stats[key]
        entry["count"] += 1
        if status == "failed":
            entry["failed_count"] += 1
        if ts_iso < entry["first_seen"]:
            entry["first_seen"] = ts_iso
        if ts_iso > entry["last_seen"]:
            entry["last_seen"] = ts_iso
        if len(entry["timestamps"]) < 15:
            entry["timestamps"].append(ts_iso)
        if len(entry["event_ids"]) < 25:
            entry["event_ids"].append(ev_id)
        entry["activities"][act] += 1
        entry["total_volume_mb"] += float(vol)

    for row in df.itertuples(index=False):
        ts_iso = getattr(row, "timestamp_iso", str(row.timestamp))
        ev_id = str(getattr(row, "event_id", ""))
        status = str(getattr(row, "login_status", "success"))
        act = str(getattr(row, "activity_type", "unknown"))
        vol = float(getattr(row, "data_volume_mb", 0.0) or 0.0)

        u = _node_id("account", str(row.user_id))
        d = _node_id("device", str(row.device_id))
        sip = _node_id("ip", str(row.source_ip))
        s = _node_id("server", str(row.server_id))
        res_name = str(row.resource_accessed)
        res_type = "database" if any(k in res_name.lower() for k in ("db-", "vault", "kms", "ledger", "iam", "auth")) else "database"
        # Group resources cleanly under database/resource node only for databases or sensitive stores
        is_db = ("db-" in res_name.lower()) or any(k in res_name.lower() for k in ("vault", "kms", "ledger", "iam", "auth-store"))

        record(u, d, "logged_into", ts_iso, ev_id, status, act, vol)
        record(d, sip, "communicated_with", ts_iso, ev_id, status, act, vol)
        record(sip, s, "connected_to", ts_iso, ev_id, status, act, vol)
        record(d, s, "connected_to", ts_iso, ev_id, status, act, vol)
        if is_db:
            r = _node_id("database", res_name)
            record(s, r, "accessed", ts_iso, ev_id, status, act, vol)
            record(u, r, "accessed", ts_iso, ev_id, status, act, vol)
        else:
            record(u, s, "accessed", ts_iso, ev_id, status, act, vol)

    return stats


def build_and_analyze_graph(
    eval_df: pd.DataFrame,
    baseline_df: Optional[pd.DataFrame] = None,
    entities: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct heterogeneous NetworkX graph and extract graph anomaly metrics."""
    server_meta = {s["server_id"]: s for s in (entities or {}).get("servers", [])}
    emp_meta = {e["user_id"]: e for e in (entities or {}).get("employees", [])}
    dev_meta = {d["device_id"]: d for d in (entities or {}).get("devices", [])}

    # Build baseline edge frequencies for novelty & frequency-spike detection
    baseline_edges: Dict[Tuple[str, str, str], int] = {}
    baseline_user_days = 1.0
    baseline_user_degree: Dict[str, float] = defaultdict(float)
    baseline_user_neighbors: Dict[str, Set[str]] = defaultdict(set)

    if baseline_df is not None and not baseline_df.empty:
        base_stats = build_edge_stats(baseline_df)
        for key, st in base_stats.items():
            baseline_edges[key] = st["count"]
            src, dst, _ = key
            if src.startswith("account:"):
                uid = src.split(":", 1)[1]
                baseline_user_neighbors[uid].add(dst)
        for uid, nbrs in baseline_user_neighbors.items():
            baseline_user_degree[uid] = float(len(nbrs))
        span = (baseline_df["timestamp"].max() - baseline_df["timestamp"].min()).total_seconds() / 86400.0
        baseline_user_days = max(1.0, span)

    eval_span = max(
        0.5,
        (eval_df["timestamp"].max() - eval_df["timestamp"].min()).total_seconds() / 86400.0,
    )
    scale_ratio = eval_span / baseline_user_days

    edge_stats = build_edge_stats(eval_df)

    G = nx.DiGraph()

    # Add employee metadata nodes (linked optionally) + account, device, ip, server, database nodes
    user_events = eval_df.groupby("user_id").agg(
        event_count=("event_id", "count"),
        failed_logins=("login_status", lambda s: int((s == "failed").sum())),
        off_hours_ratio=("is_off_hours", "mean"),
        total_volume_mb=("data_volume_mb", "sum"),
    )

    for user_id, stats in user_events.iterrows():
        uid = str(user_id)
        em = emp_meta.get(uid, {})
        nid = _node_id("account", uid)
        G.add_node(
            nid,
            raw_id=uid,
            entity_type="account",
            label=uid,
            metadata={
                "employee_id": em.get("employee_id", f"EMP-{uid}"),
                "name": em.get("name", uid),
                "department": em.get("department", "Unknown"),
                "role": em.get("role", "Employee"),
            },
            activity_stats={
                "event_count": int(stats["event_count"]),
                "failed_logins": int(stats["failed_logins"]),
                "off_hours_ratio": round(float(stats["off_hours_ratio"]), 3),
                "total_volume_mb": round(float(stats["total_volume_mb"]), 2),
            },
            is_sensitive=False,
        )
        # Represent Employee -> owns -> Account node only if employee metadata exists
        if em:
            eid = _node_id("employee", em["employee_id"])
            G.add_node(
                eid,
                raw_id=em["employee_id"],
                entity_type="employee",
                label=em["name"],
                metadata={
                    "department": em["department"],
                    "role": em["role"],
                    "account_id": uid,
                },
                activity_stats={"event_count": int(stats["event_count"])},
                is_sensitive=False,
            )
            G.add_edge(
                eid,
                nid,
                relationship_type="owns",
                frequency=1,
                failed_count=0,
                is_new=False,
                freq_ratio=1.0,
                suspicious_score=0.0,
                first_seen="",
                last_seen="",
                timestamps=[],
                event_ids=[],
                activities={"identity": 1},
            )

    # Devices
    for dev_id, grp in eval_df.groupby("device_id"):
        did = str(dev_id)
        dm = dev_meta.get(did, {})
        G.add_node(
            _node_id("device", did),
            raw_id=did,
            entity_type="device",
            label=did,
            metadata={
                "device_type": dm.get("device_type", "endpoint"),
                "owner_user_id": dm.get("owner_user_id"),
                "os": dm.get("os", "Unknown"),
                "is_shared": bool(dm.get("is_shared", False)),
            },
            activity_stats={
                "event_count": int(len(grp)),
                "unique_users": int(grp["user_id"].nunique()),
                "failed_logins": int((grp["login_status"] == "failed").sum()),
            },
            is_sensitive=False,
        )

    # IPs
    for ip_val, grp in eval_df.groupby("source_ip"):
        ip_str = str(ip_val)
        ext = _is_external_ip(ip_str)
        G.add_node(
            _node_id("ip", ip_str),
            raw_id=ip_str,
            entity_type="ip",
            label=ip_str,
            metadata={"scope": "external" if ext else "internal"},
            activity_stats={
                "event_count": int(len(grp)),
                "unique_users": int(grp["user_id"].nunique()),
                "failed_logins": int((grp["login_status"] == "failed").sum()),
            },
            is_sensitive=ext,
        )

    # Servers
    for srv_id, grp in eval_df.groupby("server_id"):
        sid = str(srv_id)
        sm = server_meta.get(sid, {})
        sens = bool(sm.get("is_sensitive", False)) or any(
            _is_sensitive_resource(r, server_meta) for r in grp["resource_accessed"].unique()
        )
        G.add_node(
            _node_id("server", sid),
            raw_id=sid,
            entity_type="server",
            label=sid,
            metadata={
                "server_type": sm.get("server_type", "server"),
                "ip": sm.get("ip", str(grp["destination_ip"].iloc[0])),
                "is_sensitive": sens,
            },
            activity_stats={
                "event_count": int(len(grp)),
                "unique_users": int(grp["user_id"].nunique()),
                "total_volume_mb": round(float(grp["data_volume_mb"].sum()), 2),
            },
            is_sensitive=sens,
        )

    # Database / sensitive resource nodes
    db_rows = eval_df[
        eval_df["resource_accessed"].str.lower().str.contains("db-|vault|kms|ledger|iam|auth-store", regex=True)
    ]
    for res_name, grp in db_rows.groupby("resource_accessed"):
        rn = str(res_name)
        sens = _is_sensitive_resource(rn, server_meta)
        G.add_node(
            _node_id("database", rn),
            raw_id=rn,
            entity_type="database",
            label=rn,
            metadata={"resource_class": "database", "is_sensitive": sens},
            activity_stats={
                "event_count": int(len(grp)),
                "unique_users": int(grp["user_id"].nunique()),
                "total_volume_mb": round(float(grp["data_volume_mb"].sum()), 2),
            },
            is_sensitive=sens,
        )

    # Add relationship edges with novelty & frequency scoring
    new_relationships: List[Dict[str, Any]] = []
    # For computing global average count per relationship type (fallback when no baseline)
    rel_counts: Dict[str, List[int]] = defaultdict(list)
    for (_, _, rel), st in edge_stats.items():
        rel_counts[rel].append(st["count"])
    rel_means = {rel: float(np.mean(vals)) for rel, vals in rel_counts.items()}
    rel_stds = {rel: max(1.0, float(np.std(vals))) for rel, vals in rel_counts.items()}

    has_baseline = baseline_df is not None and not baseline_df.empty
    for (src, dst, rel), st in edge_stats.items():
        if src not in G or dst not in G:
            continue
        base_count = baseline_edges.get((src, dst, rel), 0)
        is_new = bool(has_baseline and base_count == 0)
        expected_count = max(1.0, base_count * scale_ratio) if base_count > 0 else rel_means.get(rel, 1.0)
        freq_ratio = round(float(st["count"] / expected_count), 2)
        z_score = (st["count"] - rel_means.get(rel, 1.0)) / rel_stds.get(rel, 1.0)

        dst_sensitive = bool(G.nodes[dst].get("is_sensitive", False))
        src_sensitive = bool(G.nodes[src].get("is_sensitive", False))
        is_ext = src.startswith("ip:") and G.nodes[src]["metadata"].get("scope") == "external"
        is_ext = is_ext or (dst.startswith("ip:") and G.nodes[dst]["metadata"].get("scope") == "external")

        # Edge suspiciousness blends novelty, sensitivity, external IP, failures, and spike ratio
        edge_score = 0.0
        if is_new:
            edge_score += 28.0
        if is_ext:
            edge_score += 26.0
        if dst_sensitive or src_sensitive:
            edge_score += 18.0
        if st["failed_count"] >= 2:
            edge_score += min(24.0, st["failed_count"] * 7.0)
        if base_count > 0 and freq_ratio >= 2.2:
            edge_score += min(20.0, (freq_ratio - 1.5) * 10.0)
        if st["total_volume_mb"] >= 150.0:
            edge_score += 16.0
        if not has_baseline and z_score >= 2.0:
            edge_score += 12.0
        edge_score = round(min(100.0, edge_score), 2)

        edge_payload = {
            "relationship_type": rel,
            "frequency": int(st["count"]),
            "failed_count": int(st["failed_count"]),
            "total_volume_mb": round(float(st["total_volume_mb"]), 2),
            "is_new": is_new,
            "baseline_count": int(base_count),
            "freq_ratio": freq_ratio,
            "freq_zscore": round(float(z_score), 2),
            "suspicious_score": edge_score,
            "first_seen": st["first_seen"],
            "last_seen": st["last_seen"],
            "timestamps": st["timestamps"],
            "event_ids": st["event_ids"],
            "activities": dict(st["activities"]),
        }
        G.add_edge(src, dst, **edge_payload)

        if is_new:
            new_relationships.append(
                {
                    "source": src,
                    "source_label": G.nodes[src]["label"],
                    "source_type": G.nodes[src]["entity_type"],
                    "target": dst,
                    "target_label": G.nodes[dst]["label"],
                    "target_type": G.nodes[dst]["entity_type"],
                    "relationship_type": rel,
                    "frequency": int(st["count"]),
                    "suspicious_score": edge_score,
                    "target_sensitive": dst_sensitive,
                    "first_seen": st["first_seen"],
                    "last_seen": st["last_seen"],
                }
            )

    # Undirected operational view (exclude employee->account identity edges for analytics)
    op_nodes = [n for n, d in G.nodes(data=True) if d.get("entity_type") != "employee"]
    G_op = G.subgraph(op_nodes).to_undirected()

    # Graph algorithms
    degree_centrality = nx.degree_centrality(G_op) if len(G_op) > 1 else {}
    # Use sampled betweenness for larger graphs to stay fast
    if len(G_op) > 250:
        betweenness = nx.betweenness_centrality(G_op, k=min(100, len(G_op)), seed=42)
    else:
        betweenness = nx.betweenness_centrality(G_op) if len(G_op) > 2 else {}

    components = list(nx.connected_components(G_op))
    comp_map: Dict[str, int] = {}
    for cid, comp in enumerate(components):
        for n in comp:
            comp_map[n] = cid

    communities_list: List[Set[str]] = []
    if len(G_op) > 1 and G_op.number_of_edges() > 0:
        try:
            communities_list = list(nx.algorithms.community.greedy_modularity_communities(G_op))
        except Exception:
            communities_list = components
    comm_map: Dict[str, int] = {}
    for cid, comm in enumerate(communities_list):
        for n in comm:
            comm_map[n] = cid

    # Identify shared devices accessed by multiple accounts (potential pivot indicator, NOT proof of attack)
    device_accounts: Dict[str, List[str]] = defaultdict(list)
    for src, dst, data in G.edges(data=True):
        if data.get("relationship_type") == "logged_into" and src.startswith("account:") and dst.startswith("device:"):
            device_accounts[dst].append(src)

    # Compute per-account graph metrics and graph anomaly score (0-100)
    # NOTE: High degree alone is NOT penalized — we evaluate novelty, sensitivity,
    # external exposure, shared unexpected devices, and frequency spikes.
    account_graph_metrics: Dict[str, Dict[str, Any]] = {}
    for node, data in G.nodes(data=True):
        if data["entity_type"] != "account":
            continue
        uid = data["raw_id"]
        out_edges = list(G.out_edges(node, data=True))
        in_edges = list(G.in_edges(node, data=True))

        new_rel_count = sum(1 for _, _, d in out_edges if d.get("is_new"))
        new_device_edges = [dst for _, dst, d in out_edges if d.get("is_new") and dst.startswith("device:")]
        new_sensitive_edges = [
            dst for _, dst, d in out_edges
            if d.get("is_new") and G.nodes[dst].get("is_sensitive", False)
        ]

        # Inspect 2-hop neighborhood through devices for external IPs & sensitive servers
        user_devices = [dst for _, dst, d in out_edges if d.get("relationship_type") == "logged_into"]
        ext_ips_touched: Set[str] = set()
        shared_new_devices: List[str] = []
        sensitive_targets: Set[str] = set()
        new_srv_connections = 0
        max_freq_ratio = 1.0
        suspicious_edge_details: List[Dict[str, Any]] = []

        for _, dst, d in out_edges:
            if d.get("freq_ratio", 1.0) > max_freq_ratio:
                max_freq_ratio = d["freq_ratio"]
            if G.nodes[dst].get("is_sensitive", False):
                sensitive_targets.add(G.nodes[dst]["label"])
            if d.get("is_new") or d.get("suspicious_score", 0) >= 35:
                suspicious_edge_details.append(
                    {
                        "source": data["label"],
                        "target": G.nodes[dst]["label"],
                        "target_type": G.nodes[dst]["entity_type"],
                        "relationship_type": d["relationship_type"],
                        "is_new": bool(d.get("is_new")),
                        "frequency": d["frequency"],
                        "suspicious_score": d["suspicious_score"],
                    }
                )

        for dev in user_devices:
            if len(device_accounts.get(dev, [])) >= 2 and dev in new_device_edges:
                shared_new_devices.append(G.nodes[dev]["label"])
            for _, d_nbr, d_data in G.out_edges(dev, data=True):
                if d_data.get("is_new") and (d_nbr.startswith("server:") or d_nbr.startswith("database:")):
                    new_srv_connections += 1
                if d_nbr.startswith("ip:") and G.nodes[d_nbr]["metadata"].get("scope") == "external":
                    ext_ips_touched.add(G.nodes[d_nbr]["label"])
                    suspicious_edge_details.append(
                        {
                            "source": G.nodes[dev]["label"],
                            "target": G.nodes[d_nbr]["label"],
                            "target_type": "ip",
                            "relationship_type": d_data["relationship_type"],
                            "is_new": bool(d_data.get("is_new")),
                            "frequency": d_data["frequency"],
                            "suspicious_score": d_data["suspicious_score"],
                        }
                    )
                if d_nbr.startswith("server:") and G.nodes[d_nbr].get("is_sensitive", False):
                    sensitive_targets.add(G.nodes[d_nbr]["label"])

        # Role-aware normalization: Admin roles naturally touch more servers
        is_admin = data["metadata"].get("role") == "Admin"
        role_factor = 0.72 if is_admin else 1.0

        raw_g = 0.0
        raw_g += min(34.0, new_rel_count * 9.5) * role_factor
        raw_g += min(24.0, len(new_device_edges) * 14.0)
        raw_g += min(28.0, len(new_sensitive_edges) * 16.0) * role_factor
        raw_g += min(26.0, len(ext_ips_touched) * 20.0)
        raw_g += min(22.0, len(shared_new_devices) * 15.0)
        raw_g += min(16.0, new_srv_connections * 6.0) * role_factor
        if max_freq_ratio >= 2.2:
            raw_g += min(14.0, (max_freq_ratio - 1.5) * 6.0)

        # Gentle structural bonus ONLY when combined with novel/external exposure
        if (new_rel_count > 0 or ext_ips_touched) and betweenness.get(node, 0.0) > 0.03:
            raw_g += min(10.0, betweenness[node] * 120.0)

        graph_score = round(min(100.0, raw_g), 2)

        # Build human-readable graph evidence
        evidence: List[str] = []
        if new_device_edges:
            devs = ", ".join(G.nodes[d]["label"] for d in new_device_edges[:4])
            evidence.append(f"New device relationship(s) not seen in baseline: {devs}.")
        if shared_new_devices:
            evidence.append(
                f"Connected to shared unfamiliar device(s) also used by other accounts: {', '.join(shared_new_devices[:3])}."
            )
        if ext_ips_touched:
            evidence.append(f"Traffic linked to external IP address(es): {', '.join(sorted(ext_ips_touched)[:4])}.")
        if new_sensitive_edges:
            dbs = ", ".join(G.nodes[d]["label"] for d in new_sensitive_edges[:4])
            evidence.append(f"First-time access to sensitive resource(s): {dbs}.")
        elif new_rel_count > 0:
            evidence.append(f"{new_rel_count} new entity relationship(s) appeared compared to normal baseline.")
        if max_freq_ratio >= 2.2:
            evidence.append(f"Connection frequency surged to {max_freq_ratio:.1f}× normal baseline rate.")

        account_graph_metrics[uid] = {
            "graph_score": graph_score,
            "degree_centrality": round(float(degree_centrality.get(node, 0.0)), 4),
            "betweenness_centrality": round(float(betweenness.get(node, 0.0)), 4),
            "component_id": int(comp_map.get(node, -1)),
            "community_id": int(comm_map.get(node, -1)),
            "new_relationships": int(new_rel_count),
            "new_devices": [G.nodes[d]["label"] for d in new_device_edges],
            "shared_new_devices": shared_new_devices,
            "external_ips": sorted(ext_ips_touched),
            "sensitive_targets": sorted(sensitive_targets),
            "max_freq_ratio": max_freq_ratio,
            "evidence": evidence,
            "suspicious_edges": suspicious_edge_details[:10],
        }

    # Global graph statistics
    type_counts: Dict[str, int] = defaultdict(int)
    for _, d in G.nodes(data=True):
        type_counts[d["entity_type"]] += 1

    new_relationships.sort(key=lambda x: x["suspicious_score"], reverse=True)

    return {
        "graph": G,
        "operational_graph": G_op,
        "account_metrics": account_graph_metrics,
        "new_relationships": new_relationships[:80],
        "degree_centrality": degree_centrality,
        "betweenness_centrality": betweenness,
        "component_map": comp_map,
        "community_map": comm_map,
        "stats": {
            "total_nodes": int(G.number_of_nodes()),
            "operational_nodes": int(G_op.number_of_nodes()),
            "total_edges": int(G.number_of_edges()),
            "connected_components": int(len(components)),
            "communities_detected": int(len(communities_list)),
            "new_relationships_count": int(len(new_relationships)),
            "node_type_counts": dict(type_counts),
            "density": round(float(nx.density(G_op)), 4) if len(G_op) > 1 else 0.0,
        },
        "device_accounts": {k: v for k, v in device_accounts.items()},
    }


def serialize_graph_for_ui(
    graph_result: Dict[str, Any],
    account_risks: Dict[str, Dict[str, Any]],
    flagged_entities: Optional[Set[str]] = None,
    attack_path_edges: Optional[Set[Tuple[str, str]]] = None,
    max_nodes: int = 160,
) -> Dict[str, Any]:
    """Serialize graph into a Cytoscape-ready JSON payload.

    To keep the interactive canvas snappy and legible, prioritizes all flagged,
    sensitive, external-IP, and anomalous entities plus their immediate neighbors,
    while preserving full counts in stats.
    """
    G: nx.DiGraph = graph_result["graph"]
    flagged = flagged_entities or set()
    attack_edges = attack_path_edges or set()
    deg_map = graph_result["degree_centrality"]
    bet_map = graph_result["betweenness_centrality"]
    comm_map = graph_result["community_map"]

    # Score nodes for visual inclusion priority (exclude employee identity nodes from default clutter)
    priority_scores: Dict[str, float] = {}
    for n, d in G.nodes(data=True):
        if d["entity_type"] == "employee":
            continue
        p = 0.0
        raw = d["raw_id"]
        if n in flagged or raw in flagged:
            p += 100.0
        if d["entity_type"] == "account" and raw in account_risks:
            p += account_risks[raw].get("risk_score", 0.0)
        if d.get("is_sensitive", False):
            p += 45.0
        if d["entity_type"] == "ip" and d["metadata"].get("scope") == "external":
            p += 60.0
        if d["entity_type"] == "database":
            p += 40.0
        p += min(15.0, d["activity_stats"].get("event_count", 0) * 0.4)
        priority_scores[n] = p

    selected: Set[str] = set(
        n for n, _ in sorted(priority_scores.items(), key=lambda x: x[1], reverse=True)[:max_nodes]
    )

    # Guarantee every suspicious edge's endpoints are included
    for u, v, ed in G.edges(data=True):
        if ed.get("suspicious_score", 0) >= 45 or ed.get("is_new"):
            if G.nodes[u]["entity_type"] != "employee" and G.nodes[v]["entity_type"] != "employee":
                selected.add(u)
                selected.add(v)

    nodes_out: List[Dict[str, Any]] = []
    for n in selected:
        d = G.nodes[n]
        raw = d["raw_id"]
        etype = d["entity_type"]
        risk_info = account_risks.get(raw, {}) if etype == "account" else {}
        risk_score = float(risk_info.get("risk_score", 0.0))
        risk_cat = risk_info.get("risk_category", "Low")
        is_flagged = (
            (n in flagged)
            or (raw in flagged)
            or risk_cat in ("High", "Critical")
            or (etype == "ip" and d["metadata"].get("scope") == "external")
        )
        nodes_out.append(
            {
                "id": n,
                "raw_id": raw,
                "label": d["label"],
                "entity_type": etype,
                "is_sensitive": bool(d.get("is_sensitive", False)),
                "is_flagged": bool(is_flagged),
                "risk_score": round(risk_score, 1),
                "risk_category": risk_cat,
                "degree_centrality": round(float(deg_map.get(n, 0.0)), 4),
                "betweenness_centrality": round(float(bet_map.get(n, 0.0)), 4),
                "community_id": int(comm_map.get(n, -1)),
                "metadata": d.get("metadata", {}),
                "activity_stats": d.get("activity_stats", {}),
            }
        )

    edges_out: List[Dict[str, Any]] = []
    for u, v, ed in G.edges(data=True):
        if u not in selected or v not in selected:
            continue
        is_attack_edge = (u, v) in attack_edges or (G.nodes[u]["raw_id"], G.nodes[v]["raw_id"]) in attack_edges
        edges_out.append(
            {
                "id": f"{u}__{ed['relationship_type']}__{v}",
                "source": u,
                "target": v,
                "relationship_type": ed["relationship_type"],
                "frequency": ed["frequency"],
                "failed_count": ed.get("failed_count", 0),
                "is_new": bool(ed.get("is_new", False)),
                "freq_ratio": ed.get("freq_ratio", 1.0),
                "suspicious_score": ed.get("suspicious_score", 0.0),
                "is_suspicious": bool(ed.get("suspicious_score", 0) >= 35 or ed.get("is_new")),
                "is_attack_path": bool(is_attack_edge),
                "first_seen": ed.get("first_seen", ""),
                "last_seen": ed.get("last_seen", ""),
                "total_volume_mb": ed.get("total_volume_mb", 0.0),
            }
        )

    return {
        "nodes": nodes_out,
        "edges": edges_out,
        "stats": graph_result["stats"],
        "new_relationships": graph_result["new_relationships"][:30],
        "is_subgraph_capped": len(priority_scores) > max_nodes,
        "displayed_node_count": len(nodes_out),
        "total_operational_nodes": len(priority_scores),
    }
