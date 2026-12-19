"""SQLite persistence layer for CyberGraph analysis runs, events, alerts, and evaluations."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.config import DB_PATH


@contextmanager
def get_conn(db_path: Path = DB_PATH):
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Path = DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS analysis_runs (
                run_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                source_type TEXT NOT NULL,
                is_simulated INTEGER NOT NULL DEFAULT 1,
                dataset_name TEXT,
                summary_json TEXT NOT NULL,
                graph_json TEXT NOT NULL,
                analytics_json TEXT NOT NULL,
                accounts_json TEXT NOT NULL,
                evaluation_json TEXT,
                config_json TEXT NOT NULL,
                data_quality_json TEXT NOT NULL,
                stages_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT NOT NULL,
                run_id TEXT NOT NULL,
                title TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                risk_score REAL NOT NULL,
                risk_category TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'New',
                analyst_notes TEXT DEFAULT '',
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (run_id, alert_id),
                FOREIGN KEY (run_id) REFERENCES analysis_runs(run_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS app_config (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS raw_uploads (
                upload_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                created_at TEXT NOT NULL,
                row_count INTEGER NOT NULL,
                valid_row_count INTEGER NOT NULL,
                quality_json TEXT NOT NULL,
                preview_json TEXT NOT NULL,
                csv_path TEXT NOT NULL
            );
            """
        )


def save_config(key: str, value: Dict[str, Any], db_path: Path = DB_PATH) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO app_config (key, value_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
            """,
            (key, json.dumps(value), now),
        )


def load_config(key: str, db_path: Path = DB_PATH) -> Optional[Dict[str, Any]]:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT value_json FROM app_config WHERE key = ?", (key,)).fetchone()
        return json.loads(row["value_json"]) if row else None


def save_run(run_data: Dict[str, Any], db_path: Path = DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO analysis_runs (
                run_id, created_at, source_type, is_simulated, dataset_name,
                summary_json, graph_json, analytics_json, accounts_json,
                evaluation_json, config_json, data_quality_json, stages_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_data["run_id"],
                run_data["created_at"],
                run_data["source_type"],
                1 if run_data.get("is_simulated", True) else 0,
                run_data.get("dataset_name", ""),
                json.dumps(run_data["summary"]),
                json.dumps(run_data["graph"]),
                json.dumps(run_data["analytics"]),
                json.dumps(run_data["accounts"]),
                json.dumps(run_data["evaluation"]) if run_data.get("evaluation") else None,
                json.dumps(run_data["config"]),
                json.dumps(run_data["data_quality"]),
                json.dumps(run_data.get("stages", [])),
            ),
        )
        conn.execute("DELETE FROM alerts WHERE run_id = ?", (run_data["run_id"],))
        for alert in run_data.get("alerts", []):
            conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, run_id, title, alert_type, risk_score,
                    risk_category, status, analyst_notes, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_id"],
                    run_data["run_id"],
                    alert["title"],
                    alert["alert_type"],
                    float(alert["risk_score"]),
                    alert["risk_category"],
                    alert.get("status", "New"),
                    alert.get("analyst_notes", ""),
                    json.dumps(alert),
                    run_data["created_at"],
                ),
            )


def get_latest_run_id(db_path: Path = DB_PATH) -> Optional[str]:
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT run_id FROM analysis_runs ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        return row["run_id"] if row else None


def get_run(run_id: Optional[str] = None, db_path: Path = DB_PATH) -> Optional[Dict[str, Any]]:
    target = run_id or get_latest_run_id(db_path)
    if not target:
        return None
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM analysis_runs WHERE run_id = ?", (target,)).fetchone()
        if not row:
            return None
        alert_rows = conn.execute(
            "SELECT status, analyst_notes, payload_json FROM alerts WHERE run_id = ? ORDER BY risk_score DESC",
            (target,),
        ).fetchall()
        alerts = []
        for a in alert_rows:
            payload = json.loads(a["payload_json"])
            payload["status"] = a["status"]
            payload["analyst_notes"] = a["analyst_notes"]
            alerts.append(payload)
        return {
            "run_id": row["run_id"],
            "created_at": row["created_at"],
            "source_type": row["source_type"],
            "is_simulated": bool(row["is_simulated"]),
            "dataset_name": row["dataset_name"],
            "summary": json.loads(row["summary_json"]),
            "graph": json.loads(row["graph_json"]),
            "analytics": json.loads(row["analytics_json"]),
            "accounts": json.loads(row["accounts_json"]),
            "evaluation": json.loads(row["evaluation_json"]) if row["evaluation_json"] else None,
            "config": json.loads(row["config_json"]),
            "data_quality": json.loads(row["data_quality_json"]),
            "stages": json.loads(row["stages_json"]),
            "alerts": alerts,
        }


def list_alerts(run_id: Optional[str] = None, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    target = run_id or get_latest_run_id(db_path)
    if not target:
        return []
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT status, analyst_notes, payload_json FROM alerts WHERE run_id = ? ORDER BY risk_score DESC",
            (target,),
        ).fetchall()
    result = []
    for r in rows:
        payload = json.loads(r["payload_json"])
        payload["status"] = r["status"]
        payload["analyst_notes"] = r["analyst_notes"]
        result.append(payload)
    return result


def get_alert(alert_id: str, run_id: Optional[str] = None, db_path: Path = DB_PATH) -> Optional[Dict[str, Any]]:
    target = run_id or get_latest_run_id(db_path)
    if not target:
        return None
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT status, analyst_notes, payload_json FROM alerts WHERE run_id = ? AND alert_id = ?",
            (target, alert_id),
        ).fetchone()
    if not row:
        return None
    payload = json.loads(row["payload_json"])
    payload["status"] = row["status"]
    payload["analyst_notes"] = row["analyst_notes"]
    return payload


def update_alert_status(
    alert_id: str,
    status: str,
    analyst_notes: Optional[str] = None,
    run_id: Optional[str] = None,
    db_path: Path = DB_PATH,
) -> Optional[Dict[str, Any]]:
    target = run_id or get_latest_run_id(db_path)
    if not target:
        return None
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT status, analyst_notes, payload_json FROM alerts WHERE run_id = ? AND alert_id = ?",
            (target, alert_id),
        ).fetchone()
        if not row:
            return None
        new_notes = analyst_notes if analyst_notes is not None else row["analyst_notes"]
        payload = json.loads(row["payload_json"])
        payload["status"] = status
        payload["analyst_notes"] = new_notes
        conn.execute(
            "UPDATE alerts SET status = ?, analyst_notes = ?, payload_json = ? WHERE run_id = ? AND alert_id = ?",
            (status, new_notes, json.dumps(payload), target, alert_id),
        )
    return payload


def save_upload_meta(meta: Dict[str, Any], db_path: Path = DB_PATH) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO raw_uploads (
                upload_id, filename, created_at, row_count, valid_row_count,
                quality_json, preview_json, csv_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                meta["upload_id"],
                meta["filename"],
                meta["created_at"],
                meta["row_count"],
                meta["valid_row_count"],
                json.dumps(meta["quality"]),
                json.dumps(meta["preview"]),
                meta["csv_path"],
            ),
        )


def get_upload_meta(upload_id: str, db_path: Path = DB_PATH) -> Optional[Dict[str, Any]]:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM raw_uploads WHERE upload_id = ?", (upload_id,)).fetchone()
    if not row:
        return None
    return {
        "upload_id": row["upload_id"],
        "filename": row["filename"],
        "created_at": row["created_at"],
        "row_count": row["row_count"],
        "valid_row_count": row["valid_row_count"],
        "quality": json.loads(row["quality_json"]),
        "preview": json.loads(row["preview_json"]),
        "csv_path": row["csv_path"],
    }


def list_runs(limit: int = 10, db_path: Path = DB_PATH) -> List[Dict[str, Any]]:
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT run_id, created_at, source_type, is_simulated, dataset_name, summary_json
            FROM analysis_runs ORDER BY created_at DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [
        {
            "run_id": r["run_id"],
            "created_at": r["created_at"],
            "source_type": r["source_type"],
            "is_simulated": bool(r["is_simulated"]),
            "dataset_name": r["dataset_name"],
            "summary": json.loads(r["summary_json"]),
        }
        for r in rows
    ]
