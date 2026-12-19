"""End-to-end verification tests for the CyberGraph pipeline and REST API."""

import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from backend.config import RiskConfig, SyntheticConfig
from backend.data.generator import generate_synthetic_datasets
from backend.main import app
from backend.pipeline import run_full_analysis
from backend.preprocessing.pipeline import ValidationError, validate_and_preprocess_csv


def test_synthetic_generator_separates_labels():
    syn = generate_synthetic_datasets(SyntheticConfig(seed=7))
    label_cols = {"is_anomaly", "label", "scenario", "ground_truth"}
    assert label_cols.isdisjoint(syn["normal_df"].columns)
    assert label_cols.isdisjoint(syn["eval_df"].columns)
    assert len(syn["entities"]["employees"]) == 100
    assert len(syn["entities"]["devices"]) == 150
    assert len(syn["entities"]["servers"]) == 20
    assert sum(v["is_anomaly"] for v in syn["ground_truth_accounts"].values()) > 0


def test_csv_validation_rejects_bad_schema():
    bad_csv = b"foo,bar\n1,2\n"
    try:
        validate_and_preprocess_csv(csv_bytes=bad_csv)
        assert False, "Expected ValidationError for missing columns"
    except ValidationError as exc:
        assert "Missing required column" in str(exc)


def test_csv_validation_cleans_duplicates_and_bad_ts():
    csv_bytes = (
        "timestamp,user_id,device_id,source_ip,destination_ip,server_id,resource_accessed,activity_type,login_status,is_anomaly\n"
        "2026-12-10T09:00:00Z,U1,D1,10.0.0.1,10.20.1.1,SRV-01,APP-CRM,login,success,0\n"
        "2026-12-10T09:00:00Z,U1,D1,10.0.0.1,10.20.1.1,SRV-01,APP-CRM,login,success,0\n"
        "not-a-timestamp,U2,D2,10.0.0.2,10.20.1.1,SRV-01,APP-CRM,login,fail,1\n"
        "2026-12-10T09:05:00Z,U2,D2,10.0.0.2,10.20.1.1,SRV-01,APP-CRM,login,denied,1\n"
    ).encode("utf-8")
    clean_df, quality, preview = validate_and_preprocess_csv(csv_bytes=csv_bytes)
    assert quality["valid_rows"] == 2
    assert quality["duplicates_removed"] == 1
    assert quality["invalid_timestamps_dropped"] == 1
    assert "is_anomaly" not in clean_df.columns
    assert quality["label_columns_stripped"] == ["is_anomaly"]
    assert clean_df["login_status"].tolist() == ["success", "failed"]


def test_full_pipeline_produces_real_alerts_and_eval():
    run = run_full_analysis(risk_config=RiskConfig(), synthetic_config=SyntheticConfig(seed=42))
    assert run["summary"]["monitored_accounts"] == 100
    assert run["summary"]["events_analyzed"] > 500
    assert len(run["alerts"]) >= 3
    coord = [a for a in run["alerts"] if a["alert_type"] == "coordinated_cluster"]
    assert len(coord) >= 2
    assert len(coord[0]["attack_path"]) >= 2
    assert run["evaluation"] is not None
    assert len(run["evaluation"]["models"]) == 3


def test_api_end_to_end():
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["has_run"] is True

        dash = client.get("/api/dashboard")
        assert dash.status_code == 200
        alerts = dash.json()["alerts"]
        assert len(alerts) > 0

        aid = alerts[0]["alert_id"]
        upd = client.patch(
            f"/api/alerts/{aid}/status",
            json={"status": "Investigating", "analyst_notes": "Checking endpoint telemetry."},
        )
        assert upd.status_code == 200
        assert upd.json()["status"] == "Investigating"

        graph = client.get("/api/graph?suspicious_only=true")
        assert graph.status_code == 200
        assert len(graph.json()["nodes"]) > 0

        # Upload sample CSV and run analysis
        sample = client.get("/api/samples/events")
        assert sample.status_code == 200
        up = client.post(
            "/api/upload/csv",
            files={"file": ("test.csv", io.BytesIO(sample.content), "text/csv")},
        )
        assert up.status_code == 200
        upload_id = up.json()["upload_id"]
        an = client.post("/api/analyze/upload", json={"upload_id": upload_id, "use_synthetic_baseline": True})
        assert an.status_code == 200
        assert an.json()["alerts_count"] >= 0

        # Serve frontend HTML
        idx = client.get("/")
        assert idx.status_code == 200
        assert "CyberGraph" in idx.text

        # Restore a simulated run as latest so dashboard starts with simulated benchmark
        demo = client.post("/api/analyze/demo", json={"seed": 42})
        assert demo.status_code == 200
