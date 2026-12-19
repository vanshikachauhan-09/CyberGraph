"""Temporal behaviour analysis using Pandas time-window operations.

Detects:
  - Unusual login-time deviations relative to baseline normal hours.
  - Sudden changes in device usage (new/multiple devices in short window).
  - Sudden increases in server connections (burst windows).
  - Unusual sequences of related activities (e.g. failed logins -> success -> sensitive export).
  - Multiple suspicious events clustered within a configurable time window.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

import numpy as np
import pandas as pd

SENSITIVE_RE = "db-|payroll|pii|customer|secret|kms|ledger|wire|iam|auth-store|hr-records|contracts"


def analyze_temporal_behaviour(
    eval_df: pd.DataFrame,
    baseline_df: Optional[pd.DataFrame] = None,
    window_minutes: int = 30,
) -> Dict[str, Any]:
    """Run Pandas sliding/bucketed time-window analysis per account."""
    window_rule = f"{max(5, int(window_minutes))}min"

    # Build baseline user profiles (active hours, typical devices, normal hourly rate)
    base_hours: Dict[str, tuple[float, float]] = {}
    base_devices: Dict[str, Set[str]] = {}
    base_bucket_peak: Dict[str, float] = {}
    has_baseline = baseline_df is not None and not baseline_df.empty

    if has_baseline:
        for uid, grp in baseline_df.groupby("user_id"):
            u = str(uid)
            h_mean = float(grp["hour"].mean())
            h_std = max(1.8, float(grp["hour"].std()) if len(grp) > 1 else 2.2)
            base_hours[u] = (h_mean, h_std)
            base_devices[u] = set(grp["device_id"].astype(str).unique())
            buckets = grp.set_index("timestamp").resample(window_rule)["server_id"].nunique()
            base_bucket_peak[u] = float(max(1, buckets.max())) if len(buckets) > 0 else 1.0

    account_temporal: Dict[str, Dict[str, Any]] = {}
    flagged_windows: List[Dict[str, Any]] = []

    df_sorted = eval_df.sort_values("timestamp").copy()

    for uid_raw, grp in df_sorted.groupby("user_id"):
        uid = str(uid_raw)
        grp = grp.sort_values("timestamp").copy()
        evidence: List[str] = []
        sequences_detected: List[Dict[str, Any]] = []
        user_flagged_windows: List[Dict[str, Any]] = []

        # 1. Unusual login-time detection
        off_hours_events = grp[grp["is_off_hours"] == 1]
        off_hours_count = int(len(off_hours_events))
        off_hours_ratio = float(off_hours_count / max(1, len(grp)))
        hour_deviation_max = 0.0
        if uid in base_hours:
            hm, hs = base_hours[uid]
            # Circular hour difference on 24h clock
            diffs = np.abs(grp["hour"].values - hm)
            circ_diffs = np.minimum(diffs, 24.0 - diffs)
            z_hours = circ_diffs / hs
            hour_deviation_max = float(np.max(z_hours)) if len(z_hours) else 0.0

        unusual_time_score = 0.0
        if off_hours_count >= 2:
            unusual_time_score += min(30.0, off_hours_ratio * 55.0 + off_hours_count * 2.5)
        if hour_deviation_max >= 2.6 and off_hours_count >= 1:
            unusual_time_score += min(18.0, (hour_deviation_max - 2.0) * 6.5)
        if unusual_time_score >= 16.0:
            hours_sample = sorted(off_hours_events["hour"].unique().tolist())
            hrs_fmt = ", ".join(f"{h:02d}:00" for h in hours_sample[:4])
            evidence.append(
                f"{off_hours_count} off-hours event(s) detected outside normal baseline schedule (hours: {hrs_fmt} UTC)."
            )

        # 2. Time-window bursts (Pandas Grouper)
        grp_idx = grp.set_index("timestamp")
        win_agg = grp_idx.groupby(pd.Grouper(freq=window_rule)).agg(
            event_count=("event_id", "count"),
            unique_devices=("device_id", "nunique"),
            unique_servers=("server_id", "nunique"),
            failed_count=("login_status", lambda s: int((s == "failed").sum())),
            volume_mb=("data_volume_mb", "sum"),
            off_hours=("is_off_hours", "sum"),
            has_sensitive=("resource_accessed", lambda s: int(s.str.lower().str.contains(SENSITIVE_RE, regex=True).any())),
            has_export=("activity_type", lambda s: int(s.str.lower().str.contains("export|download", regex=True).any())),
        )
        win_agg = win_agg[win_agg["event_count"] > 0]

        max_win_devices = int(win_agg["unique_devices"].max()) if not win_agg.empty else 0
        max_win_servers = int(win_agg["unique_servers"].max()) if not win_agg.empty else 0
        max_win_events = int(win_agg["event_count"].max()) if not win_agg.empty else 0
        base_srv_peak = base_bucket_peak.get(uid, 2.0)

        device_change_score = 0.0
        known_devs = base_devices.get(uid, set())
        new_devs_in_eval = set(grp["device_id"].astype(str).unique()) - known_devs if has_baseline else set()
        if max_win_devices >= 2:
            device_change_score += min(24.0, (max_win_devices - 1) * 14.0)
        if new_devs_in_eval and max_win_devices >= 1:
            device_change_score += min(16.0, len(new_devs_in_eval) * 10.0)
            evidence.append(
                f"Sudden device switch detected: {len(new_devs_in_eval)} unfamiliar device(s) active during evaluation window."
            )
        elif max_win_devices >= 3:
            evidence.append(
                f"Used {max_win_devices} unique devices within a single {window_minutes}-minute window."
            )

        server_burst_score = 0.0
        if max_win_servers >= base_srv_peak + 1 and max_win_servers >= 2:
            server_burst_score += min(20.0, (max_win_servers - base_srv_peak) * 9.0)
            evidence.append(
                f"Server connection spike: {max_win_servers} servers in {window_minutes} min (baseline peak: {int(base_srv_peak)})."
            )

        # Record high-activity or suspicious windows
        for w_start, w_row in win_agg.iterrows():
            w_score = 0.0
            if w_row["failed_count"] >= 2:
                w_score += 20
            if w_row["has_sensitive"] and w_row["off_hours"] > 0:
                w_score += 28
            if w_row["has_export"] and w_row["volume_mb"] >= 80:
                w_score += 25
            if w_row["unique_devices"] >= 2:
                w_score += 18
            if w_row["event_count"] >= 4:
                w_score += 14
            if w_score >= 30:
                w_end = w_start + pd.Timedelta(minutes=window_minutes)
                w_obj = {
                    "user_id": uid,
                    "window_start": w_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "window_end": w_end.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "event_count": int(w_row["event_count"]),
                    "unique_devices": int(w_row["unique_devices"]),
                    "unique_servers": int(w_row["unique_servers"]),
                    "failed_count": int(w_row["failed_count"]),
                    "volume_mb": round(float(w_row["volume_mb"]), 2),
                    "severity_score": round(float(min(100.0, w_score)), 1),
                }
                user_flagged_windows.append(w_obj)
                flagged_windows.append(w_obj)

        # 3. Suspicious activity sequence detection within window_minutes
        times = grp["timestamp"].tolist()
        statuses = grp["login_status"].tolist()
        activities = grp["activity_type"].tolist()
        resources = grp["resource_accessed"].tolist()
        volumes = grp["data_volume_mb"].tolist()
        devices = grp["device_id"].tolist()

        seq_score = 0.0
        # Sequence A: >=2 failed logins followed by successful login within window
        for i in range(len(grp)):
            if statuses[i] == "failed":
                fails = 1
                j = i + 1
                while j < len(grp) and (times[j] - times[i]).total_seconds() <= window_minutes * 60:
                    if statuses[j] == "failed":
                        fails += 1
                    elif statuses[j] == "success" and fails >= 2:
                        seq_desc = (
                            f"{fails} failed login(s) followed by successful access to {resources[j]} "
                            f"within {int((times[j]-times[i]).total_seconds()/60)} min."
                        )
                        sequences_detected.append(
                            {
                                "pattern": "failed_login_to_success",
                                "start": times[i].strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "end": times[j].strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "description": seq_desc,
                            }
                        )
                        seq_score = max(seq_score, 26.0)
                        break
                    j += 1

        # Sequence B: Login -> Sensitive Resource Access / Bulk Export within window
        for i in range(len(grp)):
            if "login" in str(activities[i]).lower() and statuses[i] == "success":
                for j in range(i + 1, len(grp)):
                    delta_min = (times[j] - times[i]).total_seconds() / 60.0
                    if delta_min > window_minutes:
                        break
                    res_low = str(resources[j]).lower()
                    is_sens = any(k in res_low for k in ("db-", "payroll", "pii", "customer", "secret", "kms", "ledger", "wire", "iam", "auth-store"))
                    is_bulk = ("export" in str(activities[j]).lower()) or (float(volumes[j]) >= 120.0)
                    is_unfam = bool(has_baseline and str(devices[i]) not in known_devs)
                    if is_sens and (is_bulk or is_unfam):
                        seq_desc = (
                            f"Login on {devices[i]} rapidly followed by {activities[j]} on {resources[j]} "
                            f"({volumes[j]:.1f} MB) within {max(1, int(delta_min))} min."
                        )
                        sequences_detected.append(
                            {
                                "pattern": "login_to_sensitive_access",
                                "start": times[i].strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "end": times[j].strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "description": seq_desc,
                            }
                        )
                        seq_score = max(seq_score, 32.0 if is_bulk else 22.0)
                        break

        # Deduplicate sequence descriptions
        seen_pat = set()
        dedup_seqs = []
        for s in sequences_detected:
            if s["pattern"] not in seen_pat:
                seen_pat.add(s["pattern"])
                dedup_seqs.append(s)
                evidence.append(s["description"])

        cluster_bonus = min(16.0, len(user_flagged_windows) * 7.5) if user_flagged_windows else 0.0
        temporal_score = round(
            min(100.0, unusual_time_score + device_change_score + server_burst_score + seq_score + cluster_bonus),
            2,
        )

        account_temporal[uid] = {
            "temporal_score": temporal_score,
            "off_hours_count": off_hours_count,
            "off_hours_ratio": round(off_hours_ratio, 3),
            "hour_deviation_sigma": round(hour_deviation_max, 2),
            "max_window_devices": max_win_devices,
            "max_window_servers": max_win_servers,
            "max_window_events": max_win_events,
            "sequences_detected": dedup_seqs,
            "flagged_windows": user_flagged_windows[:6],
            "evidence": evidence,
        }

    # Build global activity-over-time series (hourly buckets) for Analytics page
    ts_df = df_sorted.set_index("timestamp")
    hourly = ts_df.resample("2h").agg(
        total_events=("event_id", "count"),
        failed_logins=("login_status", lambda s: int((s == "failed").sum())),
        off_hours_events=("is_off_hours", "sum"),
        sensitive_access=("resource_accessed", lambda s: int(s.str.lower().str.contains(SENSITIVE_RE, regex=True).sum())),
        volume_mb=("data_volume_mb", "sum"),
    ).reset_index()
    timeline_series = [
        {
            "bucket": r["timestamp"].strftime("%m/%d %H:%M"),
            "timestamp": r["timestamp"].strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_events": int(r["total_events"]),
            "failed_logins": int(r["failed_logins"]),
            "off_hours_events": int(r["off_hours_events"]),
            "sensitive_access": int(r["sensitive_access"]),
            "volume_mb": round(float(r["volume_mb"]), 1),
        }
        for _, r in hourly.iterrows()
    ]

    flagged_windows.sort(key=lambda w: w["severity_score"], reverse=True)

    return {
        "account_temporal": account_temporal,
        "flagged_windows": flagged_windows[:30],
        "timeline_series": timeline_series,
        "window_minutes": int(window_minutes),
    }
