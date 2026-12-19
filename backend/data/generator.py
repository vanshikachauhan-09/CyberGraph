"""Realistic synthetic enterprise security log generator.

IMPORTANT: All generated events are SIMULATED for prototype demonstration and
benchmarking. Ground-truth anomaly labels are returned strictly separately from
the event feature table so detection models never see or leak labels.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

from backend.config import SAMPLE_DIR, SyntheticConfig

DEPARTMENTS = [
    ("Engineering", 0.30, (8, 19)),
    ("Finance", 0.14, (8, 18)),
    ("HR", 0.10, (9, 17)),
    ("Sales", 0.18, (8, 19)),
    ("IT_Ops", 0.12, (7, 21)),
    ("Security", 0.06, (8, 20)),
    ("Marketing", 0.10, (9, 18)),
]

SERVER_CATALOG = [
    ("SRV-001", "application", "10.20.1.10", False, ["APP-CRM", "APP-PORTAL"]),
    ("SRV-002", "application", "10.20.1.11", False, ["APP-WIKI", "APP-TICKETS"]),
    ("SRV-003", "application", "10.20.1.12", False, ["APP-EMAIL", "APP-CALENDAR"]),
    ("SRV-004", "application", "10.20.1.13", False, ["APP-CODE", "APP-CI"]),
    ("SRV-005", "application", "10.20.1.14", False, ["APP-BUILD", "APP-ARTIFACT"]),
    ("SRV-006", "application", "10.20.1.15", False, ["APP-ANALYTICS", "APP-BI"]),
    ("SRV-007", "application", "10.20.1.16", False, ["APP-DOCS", "APP-STORAGE"]),
    ("SRV-008", "application", "10.20.1.17", False, ["APP-CHAT", "APP-MEET"]),
    ("SRV-009", "application", "10.20.1.18", False, ["APP-MKTG", "APP-CMS"]),
    ("SRV-010", "application", "10.20.1.19", False, ["APP-SALES-PIPE", "APP-QUOTES"]),
    ("SRV-011", "jump_host", "10.20.2.10", False, ["SSH-GATEWAY", "BASTION-LOGS"]),
    ("SRV-012", "jump_host", "10.20.2.11", False, ["RDP-GATEWAY", "ADMIN-CONSOLE"]),
    ("SRV-013", "infrastructure", "10.20.2.12", False, ["DNS-CONFIG", "MONITORING-DASH"]),
    ("SRV-014", "infrastructure", "10.20.2.13", False, ["LOG-AGGREGATOR", "SIEM-QUEUE"]),
    ("SRV-015", "database", "10.20.3.10", True, ["DB-PAYROLL", "DB-COMPENSATION"]),
    ("SRV-016", "database", "10.20.3.11", True, ["DB-CUSTOMERS", "DB-PII-VAULT"]),
    ("SRV-017", "database", "10.20.3.12", True, ["DB-SECRETS", "KMS-KEYS"]),
    ("SRV-018", "database", "10.20.3.13", True, ["DB-FINANCE-LEDGER", "DB-WIRE-TRANSFERS"]),
    ("SRV-019", "server", "10.20.3.14", True, ["PROD-AUTH-STORE", "IAM-POLICIES"]),
    ("SRV-020", "database", "10.20.3.15", True, ["DB-HR-RECORDS", "DB-CONTRACTS"]),
]

DEPT_NORMAL_SERVERS = {
    "Engineering": ["SRV-002", "SRV-003", "SRV-004", "SRV-005", "SRV-007", "SRV-008"],
    "Finance": ["SRV-002", "SRV-003", "SRV-006", "SRV-007", "SRV-008", "SRV-018"],
    "HR": ["SRV-002", "SRV-003", "SRV-007", "SRV-008", "SRV-020"],
    "Sales": ["SRV-001", "SRV-002", "SRV-003", "SRV-006", "SRV-008", "SRV-010"],
    "IT_Ops": ["SRV-002", "SRV-003", "SRV-004", "SRV-005", "SRV-011", "SRV-012", "SRV-013", "SRV-014", "SRV-019"],
    "Security": ["SRV-002", "SRV-003", "SRV-007", "SRV-011", "SRV-013", "SRV-014", "SRV-019"],
    "Marketing": ["SRV-001", "SRV-002", "SRV-003", "SRV-006", "SRV-007", "SRV-008", "SRV-009"],
}

FIRST_NAMES = [
    "Aarav", "Maya", "Liam", "Sofia", "Noah", "Priya", "Ethan", "Chloe", "Rohan", "Zara",
    "Daniel", "Ananya", "Lucas", "Hannah", "Arjun", "Elena", "Mateo", "Nadia", "Owen", "Kavya",
]
LAST_NAMES = [
    "Patel", "Chen", "Miller", "Sharma", "Garcia", "Kim", "Brooks", "Nair", "Lopez", "Singh",
    "Wright", "Verma", "Diaz", "Foster", "Mehta", "Park", "Reed", "Iyer", "Ross", "Das",
]


def _pick_normal_timestamp(rng: np.random.Generator, day_start: datetime, hour_range: Tuple[int, int]) -> datetime:
    lo, hi = hour_range
    hour = int(np.clip(rng.normal((lo + hi) / 2.0, (hi - lo) / 3.8), lo, hi))
    minute = int(rng.integers(0, 60))
    second = int(rng.integers(0, 60))
    return day_start + timedelta(hours=hour, minutes=minute, seconds=second)


def generate_synthetic_datasets(config: SyntheticConfig | None = None) -> Dict[str, Any]:
    """Generate both a clean normal baseline dataset and a labelled evaluation dataset.

    Returns a dictionary containing:
      - normal_df: baseline normal events (no label columns)
      - eval_df: mixed evaluation events (NO label columns — safe for ML/graph engines)
      - ground_truth_events: list/DataFrame of event-level labels keyed by event_id
      - ground_truth_accounts: mapping user_id -> {is_anomaly, scenario, description}
      - entities: metadata catalogs for employees, accounts, devices, servers, databases
      - scenarios: human-readable summary of injected simulated scenarios
    """
    cfg = config or SyntheticConfig()
    rng = np.random.default_rng(cfg.seed)

    # 1. Build enterprise entity catalogs
    employees: List[Dict[str, Any]] = []
    dept_names = [d[0] for d in DEPARTMENTS]
    dept_probs = [d[1] for d in DEPARTMENTS]
    dept_hours = {d[0]: d[2] for d in DEPARTMENTS}

    for i in range(1, cfg.num_employees + 1):
        dept = str(rng.choice(dept_names, p=dept_probs))
        user_id = f"USER-{i:03d}"
        emp_id = f"EMP-{i:03d}"
        first = FIRST_NAMES[(i - 1) % len(FIRST_NAMES)]
        last = LAST_NAMES[((i - 1) // len(FIRST_NAMES) + i * 3) % len(LAST_NAMES)]
        primary_subnet = 10 + (dept_names.index(dept) * 2)
        ip = f"10.{primary_subnet}.{1 + (i // 50)}.{10 + (i % 200)}"
        employees.append(
            {
                "employee_id": emp_id,
                "user_id": user_id,
                "name": f"{first} {last}",
                "department": dept,
                "role": "Admin" if dept in ("IT_Ops", "Security") else "Employee",
                "work_hours": dept_hours[dept],
                "home_ip": ip,
                "vpn_ip": f"172.16.{10 + (i % 8)}.{20 + (i % 180)}",
                "assigned_devices": [],
                "normal_servers": list(DEPT_NORMAL_SERVERS[dept]),
            }
        )

    devices: List[Dict[str, Any]] = []
    for i in range(1, cfg.num_devices + 1):
        if i <= cfg.num_employees:
            owner_idx = i - 1
            device_type = "laptop" if i % 3 != 0 else "workstation"
        elif i <= cfg.num_employees + 35:
            owner_idx = int(rng.integers(0, cfg.num_employees))
            device_type = "mobile_vdi"
        else:
            owner_idx = -1  # Shared / unassigned / lab / staging device
            device_type = "shared_terminal" if i % 2 == 0 else "staging_host"
        dev_id = f"DEV-{i:03d}"
        devices.append(
            {
                "device_id": dev_id,
                "device_type": device_type,
                "owner_user_id": employees[owner_idx]["user_id"] if owner_idx >= 0 else None,
                "os": str(rng.choice(["Windows 11", "macOS 15", "Ubuntu 24.04"])),
                "is_shared": owner_idx < 0,
            }
        )
        if owner_idx >= 0:
            employees[owner_idx]["assigned_devices"].append(dev_id)

    servers: List[Dict[str, Any]] = []
    for srv_id, srv_type, srv_ip, sensitive, resources in SERVER_CATALOG[: cfg.num_servers]:
        servers.append(
            {
                "server_id": srv_id,
                "server_type": srv_type,
                "ip": srv_ip,
                "is_sensitive": sensitive,
                "resources": resources,
            }
        )
    server_map = {s["server_id"]: s for s in servers}
    shared_devices = [d["device_id"] for d in devices if d["is_shared"]]
    if len(shared_devices) < 5:
        shared_devices = [d["device_id"] for d in devices[-8:]]

    def make_event(
        event_id: str,
        ts: datetime,
        user_id: str,
        device_id: str,
        source_ip: str,
        server_id: str,
        resource: str,
        activity_type: str,
        login_status: str,
        volume_mb: float,
    ) -> Dict[str, Any]:
        srv = server_map[server_id]
        return {
            "event_id": event_id,
            "timestamp": ts.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z"),
            "user_id": user_id,
            "device_id": device_id,
            "source_ip": source_ip,
            "destination_ip": srv["ip"],
            "server_id": server_id,
            "resource_accessed": resource,
            "activity_type": activity_type,
            "login_status": login_status,
            "data_volume_mb": round(float(max(0.1, volume_mb)), 2),
        }

    # Base date anchored cleanly in recent window
    anchor = datetime(2026, 12, 9, 0, 0, 0, tzinfo=timezone.utc)
    normal_events: List[Dict[str, Any]] = []
    ev_counter = 1

    # 2. Generate Dataset A: Normal Baseline Activity
    for day in range(cfg.normal_days):
        day_start = anchor + timedelta(days=day)
        # Ensure every employee has baseline presence across the week
        for emp in employees:
            n_ev = int(rng.integers(3, 6))
            for _ in range(n_ev):
                ts = _pick_normal_timestamp(rng, day_start, emp["work_hours"])
                dev = str(rng.choice(emp["assigned_devices"]))
                use_vpn = rng.random() < 0.15
                src_ip = emp["vpn_ip"] if use_vpn else emp["home_ip"]
                srv_id = str(rng.choice(emp["normal_servers"]))
                if srv_id not in server_map:
                    srv_id = servers[0]["server_id"]
                resource = str(rng.choice(server_map[srv_id]["resources"]))
                act_roll = rng.random()
                if act_roll < 0.36:
                    act = "login"
                elif act_roll < 0.62:
                    act = "server_connect"
                elif act_roll < 0.90:
                    act = "resource_access"
                else:
                    act = "file_download"
                # Small realistic typo failure rate (~3%)
                status = "failed" if (act == "login" and rng.random() < 0.03) else "success"
                vol = rng.lognormal(mean=1.4, sigma=0.7) if act != "file_download" else rng.lognormal(mean=2.6, sigma=0.8)
                normal_events.append(
                    make_event(f"N-{ev_counter:06d}", ts, emp["user_id"], dev, src_ip, srv_id, resource, act, status, vol)
                )
                ev_counter += 1

    # 3. Generate Dataset B: Normal evaluation period + realistic noise + injected labelled anomalies
    eval_start = anchor + timedelta(days=cfg.normal_days)
    eval_events: List[Dict[str, Any]] = []
    event_labels: List[Dict[str, Any]] = []
    eval_counter = 1

    def add_eval_event(ev_dict: Dict[str, Any], is_anom: int, scenario: str = "normal") -> None:
        eval_events.append(ev_dict)
        event_labels.append(
            {
                "event_id": ev_dict["event_id"],
                "user_id": ev_dict["user_id"],
                "is_anomaly": int(is_anom),
                "scenario": scenario,
            }
        )

    # Regular traffic over eval_days
    for day in range(cfg.eval_days):
        day_start = eval_start + timedelta(days=day)
        for emp in employees:
            n_ev = int(rng.integers(3, 6))
            for _ in range(n_ev):
                ts = _pick_normal_timestamp(rng, day_start, emp["work_hours"])
                dev = str(rng.choice(emp["assigned_devices"]))
                src_ip = emp["vpn_ip"] if rng.random() < 0.16 else emp["home_ip"]
                srv_id = str(rng.choice(emp["normal_servers"]))
                if srv_id not in server_map:
                    srv_id = servers[0]["server_id"]
                resource = str(rng.choice(server_map[srv_id]["resources"]))
                act = str(rng.choice(["login", "server_connect", "resource_access", "file_download"], p=[0.35, 0.25, 0.30, 0.10]))
                status = "failed" if (act == "login" and rng.random() < 0.035) else "success"
                vol = rng.lognormal(mean=1.4, sigma=0.7) if act != "file_download" else rng.lognormal(mean=2.6, sigma=0.8)
                ev = make_event(f"E-{eval_counter:06d}", ts, emp["user_id"], dev, src_ip, srv_id, resource, act, status, vol)
                add_eval_event(ev, 0, "normal")
                eval_counter += 1

    # Realistic benign edge cases (so benchmark isn't artificially 100% separable)
    non_admin_emps = [e for e in employees if e["department"] not in ("IT_Ops", "Security")]
    admin_emps = [e for e in employees if e["department"] in ("IT_Ops", "Security")]
    benign_late_emp = admin_emps[0] if admin_emps else employees[0]
    for offset_min in [0, 8, 17, 25]:
        ts = eval_start + timedelta(days=1, hours=22, minutes=offset_min)
        ev = make_event(
            f"E-{eval_counter:06d}",
            ts,
            benign_late_emp["user_id"],
            benign_late_emp["assigned_devices"][0],
            benign_late_emp["vpn_ip"],
            "SRV-013",
            "MONITORING-DASH",
            "server_connect",
            "success",
            rng.lognormal(1.8, 0.5),
        )
        add_eval_event(ev, 0, "normal")
        eval_counter += 1

    # Benign user who forgot password twice and logged in on secondary device
    benign_typo_emp = non_admin_emps[-1]
    for idx_m, status in enumerate(["failed", "failed", "failed", "success"]):
        ts = eval_start + timedelta(days=0, hours=9, minutes=10 + idx_m * 2)
        ev = make_event(
            f"E-{eval_counter:06d}",
            ts,
            benign_typo_emp["user_id"],
            benign_typo_emp["assigned_devices"][0],
            benign_typo_emp["home_ip"],
            benign_typo_emp["normal_servers"][0],
            server_map[benign_typo_emp["normal_servers"][0]]["resources"][0],
            "login",
            status,
            1.2,
        )
        add_eval_event(ev, 0, "normal")
        eval_counter += 1

    # Pick deterministic non-overlapping victims for simulated anomaly scenarios
    rng.shuffle(non_admin_emps)
    cursor = 0
    ground_truth_accounts: Dict[str, Dict[str, Any]] = {}
    scenarios: List[Dict[str, Any]] = []

    def next_victim() -> Dict[str, Any]:
        nonlocal cursor
        emp = non_admin_emps[cursor % len(non_admin_emps)]
        cursor += 1
        return emp

    # ---- Scenario 1: Coordinated Shared-Device Pivot & Payroll Exfiltration ----
    u1, u2 = next_victim(), next_victim()
    pivot_dev_1 = shared_devices[0]
    ext_ip_1 = "198.51.100.44"
    t0 = eval_start + timedelta(days=1, hours=2, minutes=12)
    coord1_steps = [
        (u1, pivot_dev_1, ext_ip_1, "SRV-011", "SSH-GATEWAY", "login", "failed", 0, 0.8),
        (u1, pivot_dev_1, ext_ip_1, "SRV-011", "SSH-GATEWAY", "login", "failed", 1, 0.9),
        (u1, pivot_dev_1, ext_ip_1, "SRV-011", "SSH-GATEWAY", "login", "success", 2, 1.5),
        (u1, pivot_dev_1, ext_ip_1, "SRV-011", "BASTION-LOGS", "server_connect", "success", 5, 4.2),
        (u2, pivot_dev_1, ext_ip_1, "SRV-011", "SSH-GATEWAY", "login", "success", 8, 1.6),
        (u2, pivot_dev_1, "10.20.2.10", "SRV-015", "DB-PAYROLL", "server_connect", "success", 12, 12.5),
        (u2, pivot_dev_1, "10.20.2.10", "SRV-015", "DB-PAYROLL", "resource_access", "success", 14, 148.0),
        (u2, pivot_dev_1, "10.20.2.10", "SRV-015", "DB-COMPENSATION", "data_export", "success", 17, 290.5),
        (u1, pivot_dev_1, "10.20.2.10", "SRV-015", "DB-PAYROLL", "data_export", "success", 19, 210.4),
    ]
    for emp, dev, sip, srv, res, act, st, off, vol in coord1_steps:
        ev = make_event(f"E-{eval_counter:06d}", t0 + timedelta(minutes=off), emp["user_id"], dev, sip, srv, res, act, st, vol)
        add_eval_event(ev, 1, "coordinated_payroll_pivot")
        eval_counter += 1
    for emp in (u1, u2):
        ground_truth_accounts[emp["user_id"]] = {
            "is_anomaly": 1,
            "scenario": "coordinated_payroll_pivot",
            "description": f"Coordinated off-hours pivot via {pivot_dev_1} and {ext_ip_1} into DB-PAYROLL.",
        }
    scenarios.append(
        {
            "id": "SIM-COORD-1",
            "type": "coordinated",
            "name": "Shared-Device Pivot to Payroll Database",
            "accounts": [u1["user_id"], u2["user_id"]],
            "devices": [pivot_dev_1],
            "servers": ["SRV-011", "SRV-015"],
            "simulated": True,
        }
    )

    # ---- Scenario 2: Coordinated Lateral Movement Across Staging Host & Customer PII ----
    u3, u4, u5 = next_victim(), next_victim(), next_victim()
    pivot_dev_2 = shared_devices[1]
    ext_ip_2 = "203.0.113.78"
    t1 = eval_start + timedelta(days=2, hours=1, minutes=35)
    coord2_steps = [
        (u3, pivot_dev_2, ext_ip_2, "SRV-012", "RDP-GATEWAY", "login", "failed", 0, 1.0),
        (u3, pivot_dev_2, ext_ip_2, "SRV-012", "RDP-GATEWAY", "login", "failed", 1, 1.0),
        (u3, pivot_dev_2, ext_ip_2, "SRV-012", "RDP-GATEWAY", "login", "success", 3, 2.2),
        (u3, pivot_dev_2, "10.20.2.11", "SRV-017", "DB-SECRETS", "resource_access", "success", 7, 38.0),
        (u4, pivot_dev_2, ext_ip_2, "SRV-012", "RDP-GATEWAY", "login", "success", 10, 2.0),
        (u4, pivot_dev_2, "10.20.2.11", "SRV-016", "DB-CUSTOMERS", "server_connect", "success", 13, 18.0),
        (u4, pivot_dev_2, "10.20.2.11", "SRV-016", "DB-PII-VAULT", "data_export", "success", 16, 412.0),
        (u5, u5["assigned_devices"][0], ext_ip_2, "SRV-016", "DB-CUSTOMERS", "login", "success", 20, 3.5),
        (u5, pivot_dev_2, ext_ip_2, "SRV-016", "DB-PII-VAULT", "file_download", "success", 23, 355.0),
        (u5, pivot_dev_2, "10.20.2.11", "SRV-017", "KMS-KEYS", "resource_access", "success", 26, 62.0),
    ]
    for emp, dev, sip, srv, res, act, st, off, vol in coord2_steps:
        ev = make_event(f"E-{eval_counter:06d}", t1 + timedelta(minutes=off), emp["user_id"], dev, sip, srv, res, act, st, vol)
        add_eval_event(ev, 1, "coordinated_pii_lateral")
        eval_counter += 1
    for emp in (u3, u4, u5):
        ground_truth_accounts[emp["user_id"]] = {
            "is_anomaly": 1,
            "scenario": "coordinated_pii_lateral",
            "description": f"Multi-account lateral movement across {pivot_dev_2} targeting DB-SECRETS and DB-PII-VAULT.",
        }
    scenarios.append(
        {
            "id": "SIM-COORD-2",
            "type": "coordinated",
            "name": "Lateral Movement to Customer PII & KMS",
            "accounts": [u3["user_id"], u4["user_id"], u5["user_id"]],
            "devices": [pivot_dev_2],
            "servers": ["SRV-012", "SRV-016", "SRV-017"],
            "simulated": True,
        }
    )

    # ---- Scenario 3: Coordinated Credential Spray & IAM Escalation ----
    u6, u7 = next_victim(), next_victim()
    pivot_dev_3 = shared_devices[2]
    ext_ip_3 = "192.0.2.199"
    t2 = eval_start + timedelta(days=0, hours=23, minutes=40)
    coord3_steps = [
        (u6, pivot_dev_3, ext_ip_3, "SRV-019", "PROD-AUTH-STORE", "login", "failed", 0, 0.7),
        (u6, pivot_dev_3, ext_ip_3, "SRV-019", "PROD-AUTH-STORE", "login", "failed", 1, 0.7),
        (u6, pivot_dev_3, ext_ip_3, "SRV-019", "PROD-AUTH-STORE", "login", "failed", 2, 0.8),
        (u6, pivot_dev_3, ext_ip_3, "SRV-019", "PROD-AUTH-STORE", "login", "success", 3, 2.0),
        (u6, pivot_dev_3, ext_ip_3, "SRV-019", "IAM-POLICIES", "resource_access", "success", 6, 44.0),
        (u7, pivot_dev_3, ext_ip_3, "SRV-018", "DB-WIRE-TRANSFERS", "login", "failed", 9, 0.9),
        (u7, pivot_dev_3, ext_ip_3, "SRV-018", "DB-WIRE-TRANSFERS", "login", "success", 11, 2.3),
        (u7, pivot_dev_3, ext_ip_3, "SRV-018", "DB-FINANCE-LEDGER", "data_export", "success", 15, 245.0),
    ]
    for emp, dev, sip, srv, res, act, st, off, vol in coord3_steps:
        ev = make_event(f"E-{eval_counter:06d}", t2 + timedelta(minutes=off), emp["user_id"], dev, sip, srv, res, act, st, vol)
        add_eval_event(ev, 1, "coordinated_iam_wire")
        eval_counter += 1
    for emp in (u6, u7):
        ground_truth_accounts[emp["user_id"]] = {
            "is_anomaly": 1,
            "scenario": "coordinated_iam_wire",
            "description": f"Off-hours credential spray from {ext_ip_3} via {pivot_dev_3} into IAM & Wire Transfers.",
        }
    scenarios.append(
        {
            "id": "SIM-COORD-3",
            "type": "coordinated",
            "name": "Credential Spray & Finance Escalation",
            "accounts": [u6["user_id"], u7["user_id"]],
            "devices": [pivot_dev_3],
            "servers": ["SRV-018", "SRV-019"],
            "simulated": True,
        }
    )

    # ---- Scenario 4: Individual Unusual Device & Bulk Off-Hours Access ----
    indiv_anomalies = []
    for k in range(3):
        uv = next_victim()
        foreign_dev = shared_devices[(3 + k) % len(shared_devices)]
        sensitive_srv = ["SRV-015", "SRV-018", "SRV-020"][k]
        sensitive_res = server_map[sensitive_srv]["resources"][0]
        tk = eval_start + timedelta(days=k, hours=3, minutes=5 + k * 14)
        for j in range(6):
            st = "failed" if j < 2 else "success"
            act = "login" if j < 3 else ("data_export" if j == 5 else "resource_access")
            vol = 1.0 if j < 3 else (220.0 + k * 45.0)
            sip = f"198.51.100.{120 + k}" if j < 4 else uv["vpn_ip"]
            ev = make_event(
                f"E-{eval_counter:06d}",
                tk + timedelta(minutes=j * 3),
                uv["user_id"],
                foreign_dev,
                sip,
                sensitive_srv,
                sensitive_res,
                act,
                st,
                vol,
            )
            add_eval_event(ev, 1, "individual_bulk_exfil")
            eval_counter += 1
        ground_truth_accounts[uv["user_id"]] = {
            "is_anomaly": 1,
            "scenario": "individual_bulk_exfil",
            "description": f"Unusual off-hours login from unfamiliar {foreign_dev} with bulk access to {sensitive_res}.",
        }
        indiv_anomalies.append(uv["user_id"])

    # Populate negative labels for remaining accounts
    for emp in employees:
        if emp["user_id"] not in ground_truth_accounts:
            ground_truth_accounts[emp["user_id"]] = {
                "is_anomaly": 0,
                "scenario": "normal",
                "description": "Normal baseline behaviour.",
            }

    # Add subtle individual anomaly: unusual device hopping without huge volume (harder case)
    u_subtle = next_victim()
    if ground_truth_accounts[u_subtle["user_id"]]["is_anomaly"] == 0:
        for k_dev in range(3):
            alt_dev = devices[cfg.num_employees + (k_dev * 5) % 20]["device_id"]
            ev = make_event(
                f"E-{eval_counter:06d}",
                eval_start + timedelta(days=2, hours=13, minutes=5 + k_dev * 6),
                u_subtle["user_id"],
                alt_dev,
                u_subtle["home_ip"],
                "SRV-016",
                "DB-CUSTOMERS",
                "resource_access",
                "success",
                18.5,
            )
            add_eval_event(ev, 1, "subtle_device_hop")
            eval_counter += 1
        ground_truth_accounts[u_subtle["user_id"]] = {
            "is_anomaly": 1,
            "scenario": "subtle_device_hop",
            "description": "Unexpected rapid access to DB-CUSTOMERS across 3 unfamiliar devices during daytime.",
        }

    normal_df = pd.DataFrame(normal_events).sort_values("timestamp").reset_index(drop=True)
    eval_df = pd.DataFrame(eval_events).sort_values("timestamp").reset_index(drop=True)
    gt_events_df = pd.DataFrame(event_labels)

    # Save sample CSVs for download / inspection
    normal_csv = SAMPLE_DIR / "simulated_normal_baseline.csv"
    eval_csv = SAMPLE_DIR / "simulated_security_events.csv"
    gt_csv = SAMPLE_DIR / "simulated_ground_truth_SEPARATE.csv"
    normal_df.drop(columns=["event_id"], errors="ignore").to_csv(normal_csv, index=False)
    eval_df.drop(columns=["event_id"], errors="ignore").to_csv(eval_csv, index=False)
    gt_events_df.to_csv(gt_csv, index=False)

    return {
        "normal_df": normal_df,
        "eval_df": eval_df,
        "ground_truth_events": gt_events_df,
        "ground_truth_accounts": ground_truth_accounts,
        "entities": {
            "employees": employees,
            "devices": devices,
            "servers": servers,
        },
        "scenarios": scenarios,
        "simulated": True,
        "sample_files": {
            "normal_csv": str(normal_csv),
            "eval_csv": str(eval_csv),
            "ground_truth_csv": str(gt_csv),
        },
    }
