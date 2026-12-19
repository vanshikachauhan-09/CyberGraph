"""Data validation and preprocessing pipeline for CyberGraph security logs."""

from __future__ import annotations

import io
from typing import Any, Dict, List, Tuple

import pandas as pd

from backend.config import LABEL_COLUMNS, REQUIRED_CSV_COLUMNS

# Friendly header aliases to accept common SOC export variations
HEADER_ALIASES = {
    "time": "timestamp",
    "event_time": "timestamp",
    "user": "user_id",
    "account": "user_id",
    "account_id": "user_id",
    "device": "device_id",
    "host": "device_id",
    "src_ip": "source_ip",
    "dst_ip": "destination_ip",
    "dest_ip": "destination_ip",
    "server": "server_id",
    "resource": "resource_accessed",
    "action": "activity_type",
    "event_type": "activity_type",
    "status": "login_status",
    "volume_mb": "data_volume_mb",
    "bytes_mb": "data_volume_mb",
}


class ValidationError(ValueError):
    """Raised when an uploaded CSV cannot be processed."""

    def __init__(self, message: str, details: Dict[str, Any] | None = None):
        super().__init__(message)
        self.details = details or {}


def validate_and_preprocess_csv(
    csv_bytes: bytes | None = None,
    df_input: pd.DataFrame | None = None,
    source_name: str = "dataset.csv",
    strip_labels: bool = True,
) -> Tuple[pd.DataFrame, Dict[str, Any], List[Dict[str, Any]]]:
    """Validate, clean, deduplicate, and normalize security event logs.

    Returns:
        (clean_df, quality_report, preview_rows)
    """
    if df_input is not None:
        raw_df = df_input.copy()
    elif csv_bytes is not None:
        try:
            text = csv_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            try:
                text = csv_bytes.decode("latin-1")
            except Exception as exc:
                raise ValidationError(f"Unable to decode CSV file encoding: {exc}")
        if not text.strip():
            raise ValidationError("The uploaded CSV file is empty.")
        try:
            raw_df = pd.read_csv(io.StringIO(text))
        except Exception as exc:
            raise ValidationError(
                f"Failed to parse CSV structure: {exc}",
                details={"hint": "Ensure the file uses comma delimiters and valid header rows."},
            )
    else:
        raise ValidationError("No CSV data provided.")

    if raw_df.empty:
        raise ValidationError("The dataset contains zero event rows.")

    original_row_count = int(len(raw_df))

    # Normalize column headers
    rename_map = {}
    for col in raw_df.columns:
        norm = str(col).strip().lower().replace(" ", "_").replace("-", "_")
        rename_map[col] = HEADER_ALIASES.get(norm, norm)
    raw_df = raw_df.rename(columns=rename_map)

    # Check required columns
    missing_cols = [c for c in REQUIRED_CSV_COLUMNS if c not in raw_df.columns]
    if missing_cols:
        raise ValidationError(
            f"Missing required column(s): {', '.join(missing_cols)}",
            details={
                "missing_columns": missing_cols,
                "required_columns": REQUIRED_CSV_COLUMNS,
                "found_columns": list(raw_df.columns),
                "hint": "Upload a CSV matching the CyberGraph schema or download the sample template.",
            },
        )

    # Track and strip label columns to prevent leakage
    detected_label_cols = [c for c in raw_df.columns if c in LABEL_COLUMNS]
    if strip_labels and detected_label_cols:
        raw_df = raw_df.drop(columns=detected_label_cols)

    # Missing values audit before cleaning
    missing_values_report = {
        col: int(raw_df[col].isna().sum() + (raw_df[col].astype(str).str.strip() == "").sum())
        for col in REQUIRED_CSV_COLUMNS
    }
    # Subtract double-counting for NaNs rendered as 'nan'
    missing_values_report = {}
    for col in REQUIRED_CSV_COLUMNS:
        series = raw_df[col]
        is_na = series.isna()
        is_blank = (~is_na) & (series.astype(str).str.strip() == "")
        missing_values_report[col] = int((is_na | is_blank).sum())

    # Remove exact duplicates
    dedup_subset = [c for c in REQUIRED_CSV_COLUMNS if c in raw_df.columns]
    before_dedup = len(raw_df)
    raw_df = raw_df.drop_duplicates(subset=dedup_subset, keep="first").copy()
    duplicates_removed = int(before_dedup - len(raw_df))

    # Normalize timestamps
    parsed_ts = pd.to_datetime(raw_df["timestamp"], utc=True, errors="coerce")
    invalid_ts_mask = parsed_ts.isna()
    invalid_ts_count = int(invalid_ts_mask.sum())

    rejected_reasons: List[Dict[str, Any]] = []
    if invalid_ts_count > 0:
        for idx in raw_df[invalid_ts_mask].head(10).index:
            rejected_reasons.append(
                {"row": int(idx) + 2, "reason": f"Invalid timestamp: {raw_df.loc[idx, 'timestamp']}"}
            )

    raw_df["timestamp"] = parsed_ts
    clean_df = raw_df[~invalid_ts_mask].copy()

    # Validate critical string identifiers
    critical_fields = ["user_id", "device_id", "server_id"]
    invalid_id_mask = pd.Series(False, index=clean_df.index)
    for field in critical_fields:
        bad = clean_df[field].isna() | (clean_df[field].astype(str).str.strip() == "")
        if bad.any():
            for idx in clean_df[bad].head(5).index:
                rejected_reasons.append(
                    {"row": int(idx) + 2, "reason": f"Missing critical identifier '{field}'"}
                )
        invalid_id_mask = invalid_id_mask | bad

    invalid_id_count = int(invalid_id_mask.sum())
    clean_df = clean_df[~invalid_id_mask].copy()

    if clean_df.empty:
        raise ValidationError(
            "All rows were rejected during validation (invalid timestamps or missing user/device/server IDs).",
            details={"rejected_samples": rejected_reasons[:10]},
        )

    # Clean and normalize remaining fields with safe fallbacks
    fill_defaults = {
        "source_ip": "0.0.0.0",
        "destination_ip": "0.0.0.0",
        "resource_accessed": "UNKNOWN-RESOURCE",
        "activity_type": "unknown",
        "login_status": "success",
    }
    for col, default in fill_defaults.items():
        clean_df[col] = clean_df[col].fillna(default).astype(str).str.strip()
        clean_df.loc[clean_df[col] == "", col] = default

    for col in critical_fields:
        clean_df[col] = clean_df[col].astype(str).str.strip()

    clean_df["activity_type"] = clean_df["activity_type"].str.lower()
    clean_df["login_status"] = clean_df["login_status"].str.lower()
    clean_df.loc[clean_df["login_status"].isin(["fail", "failure", "denied", "error", "401", "403"]), "login_status"] = "failed"
    clean_df.loc[clean_df["login_status"].isin(["ok", "passed", "allow", "allowed", "200"]), "login_status"] = "success"

    if "data_volume_mb" in clean_df.columns:
        clean_df["data_volume_mb"] = pd.to_numeric(clean_df["data_volume_mb"], errors="coerce").fillna(0.0).clip(lower=0.0)
        has_volume = True
    else:
        clean_df["data_volume_mb"] = 0.0
        has_volume = False

    if "event_id" not in clean_df.columns:
        clean_df["event_id"] = [f"EV-{i+1:06d}" for i in range(len(clean_df))]

    # Ensure sorted chronologically
    clean_df = clean_df.sort_values("timestamp").reset_index(drop=True)

    # Prepare ISO timestamp column for JSON serialization
    clean_df["timestamp_iso"] = clean_df["timestamp"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    clean_df["hour"] = clean_df["timestamp"].dt.hour
    clean_df["is_off_hours"] = ((clean_df["hour"] < 7) | (clean_df["hour"] >= 20)).astype(int)

    # Preview rows (first 12)
    preview_cols = REQUIRED_CSV_COLUMNS + (["data_volume_mb"] if has_volume else [])
    preview_df = clean_df.head(12).copy()
    preview_df["timestamp"] = preview_df["timestamp_iso"]
    preview_rows = preview_df[preview_cols].to_dict(orient="records")

    time_range = {
        "start": clean_df["timestamp_iso"].iloc[0],
        "end": clean_df["timestamp_iso"].iloc[-1],
    }

    quality_report = {
        "source_name": source_name,
        "original_rows": original_row_count,
        "valid_rows": int(len(clean_df)),
        "duplicates_removed": duplicates_removed,
        "invalid_timestamps_dropped": invalid_ts_count,
        "invalid_records_dropped": invalid_id_count,
        "total_dropped": int(original_row_count - len(clean_df)),
        "missing_values_before_cleaning": missing_values_report,
        "label_columns_stripped": detected_label_cols,
        "has_data_volume": has_volume,
        "time_range": time_range,
        "unique_users": int(clean_df["user_id"].nunique()),
        "unique_devices": int(clean_df["device_id"].nunique()),
        "unique_servers": int(clean_df["server_id"].nunique()),
        "unique_resources": int(clean_df["resource_accessed"].nunique()),
        "rejected_samples": rejected_reasons[:10],
        "columns_validated": REQUIRED_CSV_COLUMNS,
    }

    return clean_df, quality_report, preview_rows
