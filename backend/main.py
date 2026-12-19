"""CyberGraph FastAPI Backend Server.

Provides REST endpoints for:
  - One-click synthetic demo generation & full analysis pipeline
  - CSV upload, validation, preview, and analysis
  - Interactive Cytoscape graph payload & node detail inspection
  - Explainable alert listing, detail view, and analyst triage status updates
  - Configurable combined risk scoring weights (alpha, beta, gamma)
  - Honest model evaluation comparison (Rule-Based vs Isolation Forest vs Combined)
  - Sample CSV downloads
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.config import DATA_DIR, SAMPLE_DIR, RiskConfig, SyntheticConfig
from backend.data.generator import generate_synthetic_datasets
from backend.database import (
    get_alert,
    get_run,
    get_upload_meta,
    init_db,
    list_alerts,
    list_runs,
    load_config,
    save_config,
    save_upload_meta,
    update_alert_status,
)
from backend.pipeline import run_full_analysis
from backend.preprocessing.pipeline import ValidationError, validate_and_preprocess_csv

UPLOAD_DIR = DATA_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


def _get_risk_config() -> RiskConfig:
    stored = load_config("risk_config")
    if not stored:
        return RiskConfig()
    valid_fields = {k: v for k, v in stored.items() if k in RiskConfig.__dataclass_fields__}
    return RiskConfig(**valid_fields)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    # Ensure sample dataset files & one initial simulated run exist so dashboard is immediately alive
    if get_run() is None:
        try:
            run_full_analysis(risk_config=_get_risk_config(), synthetic_config=SyntheticConfig(seed=42))
        except Exception as exc:
            print(f"[CyberGraph] Startup seed warning: {exc}")
    yield


app = FastAPI(
    title="CyberGraph API",
    description="AI-Powered Coordinated Cyber Threat Detection Using Graph Intelligence",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeDemoRequest(BaseModel):
    seed: Optional[int] = Field(default=None, description="Random seed for fresh synthetic dataset")
    num_employees: int = Field(default=100, ge=25, le=250)
    num_devices: int = Field(default=150, ge=35, le=400)
    num_servers: int = Field(default=20, ge=8, le=30)
    alpha: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    beta: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    gamma: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    temporal_window_minutes: Optional[int] = Field(default=None, ge=5, le=180)


class AnalyzeUploadRequest(BaseModel):
    upload_id: str
    use_synthetic_baseline: bool = False
    alpha: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    beta: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    gamma: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    temporal_window_minutes: Optional[int] = Field(default=None, ge=5, le=180)


class AlertStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(New|Investigating|Resolved|False Positive)$")
    analyst_notes: Optional[str] = None


class RiskConfigUpdate(BaseModel):
    alpha: float = Field(default=0.40, ge=0.0, le=1.0)
    beta: float = Field(default=0.35, ge=0.0, le=1.0)
    gamma: float = Field(default=0.25, ge=0.0, le=1.0)
    low_max: float = Field(default=29.9, ge=5.0, le=60.0)
    medium_max: float = Field(default=54.9, ge=15.0, le=80.0)
    high_max: float = Field(default=74.9, ge=30.0, le=95.0)
    alert_threshold: float = Field(default=48.0, ge=10.0, le=90.0)
    ml_only_threshold: float = Field(default=55.0, ge=10.0, le=95.0)
    temporal_window_minutes: int = Field(default=30, ge=5, le=180)
    coordinated_window_minutes: int = Field(default=45, ge=10, le=240)


@app.get("/api/health")
def health():
    latest = get_run()
    return {
        "status": "ok",
        "service": "CyberGraph",
        "has_run": latest is not None,
        "latest_run_id": latest["run_id"] if latest else None,
    }


@app.get("/api/dashboard")
def get_dashboard(run_id: Optional[str] = None):
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="No analysis run found. Run CyberGraph Analysis first.")
    return {
        "run_id": run["run_id"],
        "created_at": run["created_at"],
        "source_type": run["source_type"],
        "is_simulated": run["is_simulated"],
        "dataset_name": run["dataset_name"],
        "summary": run["summary"],
        "analytics": run["analytics"],
        "config": run["config"],
        "data_quality": run["data_quality"],
        "stages": run["stages"],
        "alerts": run["alerts"],
        "evaluation": run["evaluation"],
    }


@app.get("/api/runs")
def get_runs(limit: int = Query(default=10, ge=1, le=50)):
    return {"runs": list_runs(limit)}


@app.get("/api/graph")
def get_graph(
    run_id: Optional[str] = None,
    entity_type: Optional[str] = None,
    suspicious_only: bool = False,
):
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="No analysis run available.")
    graph = run["graph"]
    nodes = graph["nodes"]
    edges = graph["edges"]

    if entity_type and entity_type != "all":
        allowed_types = set(t.strip() for t in entity_type.split(","))
        nodes = [n for n in nodes if n["entity_type"] in allowed_types]
        node_ids = {n["id"] for n in nodes}
        edges = [e for e in edges if e["source"] in node_ids and e["target"] in node_ids]

    if suspicious_only:
        edges = [e for e in edges if e["is_suspicious"] or e["is_attack_path"]]
        linked = set()
        for e in edges:
            linked.add(e["source"])
            linked.add(e["target"])
        nodes = [n for n in nodes if n["id"] in linked or n["is_flagged"]]

    return {
        "run_id": run["run_id"],
        "is_simulated": run["is_simulated"],
        "nodes": nodes,
        "edges": edges,
        "stats": graph["stats"],
        "new_relationships": graph["new_relationships"],
        "is_subgraph_capped": graph.get("is_subgraph_capped", False),
        "displayed_node_count": len(nodes),
        "total_operational_nodes": graph.get("total_operational_nodes", len(nodes)),
    }


@app.get("/api/alerts")
def get_alerts(
    run_id: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
):
    alerts = list_alerts(run_id)
    if category and category != "All":
        alerts = [a for a in alerts if a["risk_category"] == category]
    if status and status != "All":
        alerts = [a for a in alerts if a["status"] == status]
    return {"alerts": alerts, "total": len(alerts)}


@app.get("/api/alerts/{alert_id}")
def get_single_alert(alert_id: str, run_id: Optional[str] = None):
    alert = get_alert(alert_id, run_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return alert


@app.patch("/api/alerts/{alert_id}/status")
def patch_alert_status(alert_id: str, body: AlertStatusUpdate, run_id: Optional[str] = None):
    updated = update_alert_status(alert_id, body.status, body.analyst_notes, run_id)
    if not updated:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return updated


@app.get("/api/analytics")
def get_analytics(run_id: Optional[str] = None):
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="No analysis run available.")
    return {
        "run_id": run["run_id"],
        "is_simulated": run["is_simulated"],
        "analytics": run["analytics"],
        "accounts": run["accounts"],
        "summary": run["summary"],
    }


@app.get("/api/evaluation")
def get_evaluation(run_id: Optional[str] = None):
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="No analysis run available.")
    return {
        "run_id": run["run_id"],
        "is_simulated": run["is_simulated"],
        "evaluation": run["evaluation"],
    }


@app.get("/api/config")
def get_config():
    return _get_risk_config().to_dict()


@app.put("/api/config")
def put_config(update: RiskConfigUpdate):
    if (update.alpha + update.beta + update.gamma) <= 0:
        raise HTTPException(status_code=400, detail="At least one risk weight (alpha, beta, gamma) must be > 0.")
    if not (update.low_max < update.medium_max < update.high_max):
        raise HTTPException(status_code=400, detail="Thresholds must satisfy low_max < medium_max < high_max.")
    cfg = RiskConfig(**update.model_dump())
    save_config("risk_config", update.model_dump())
    return cfg.to_dict()


@app.post("/api/analyze/demo")
def analyze_demo(req: AnalyzeDemoRequest | None = None):
    body = req or AnalyzeDemoRequest()
    cfg = _get_risk_config()
    if body.alpha is not None:
        cfg.alpha = body.alpha
    if body.beta is not None:
        cfg.beta = body.beta
    if body.gamma is not None:
        cfg.gamma = body.gamma
    if body.temporal_window_minutes is not None:
        cfg.temporal_window_minutes = body.temporal_window_minutes

    seed = body.seed if body.seed is not None else int(datetime.now().timestamp() * 1000) % 100000
    syn_cfg = SyntheticConfig(
        num_employees=body.num_employees,
        num_devices=body.num_devices,
        num_servers=body.num_servers,
        seed=seed,
    )
    run = run_full_analysis(
        source_type="synthetic",
        is_simulated=True,
        risk_config=cfg,
        synthetic_config=syn_cfg,
    )
    return {
        "run_id": run["run_id"],
        "created_at": run["created_at"],
        "is_simulated": True,
        "dataset_name": run["dataset_name"],
        "summary": run["summary"],
        "stages": run["stages"],
        "alerts_count": len(run["alerts"]),
        "evaluation_available": run["evaluation"] is not None,
    }


@app.post("/api/upload/csv")
async def upload_csv(file: UploadFile = File(...)):
    filename = file.filename or "upload.csv"
    if not filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only .csv files are supported.")
    raw_bytes = await file.read()
    if len(raw_bytes) > 25 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="CSV file exceeds the 25 MB prototype limit.")

    try:
        clean_df, quality, preview = validate_and_preprocess_csv(
            csv_bytes=raw_bytes,
            source_name=filename,
            strip_labels=True,
        )
    except ValidationError as exc:
        return JSONResponse(
            status_code=400,
            content={"error": str(exc), "details": exc.details},
        )

    upload_id = f"UPL-{uuid.uuid4().hex[:8].upper()}"
    saved_path = UPLOAD_DIR / f"{upload_id}.csv"
    clean_df.drop(columns=["timestamp_iso", "hour", "is_off_hours"], errors="ignore").to_csv(saved_path, index=False)

    meta = {
        "upload_id": upload_id,
        "filename": filename,
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "row_count": quality["original_rows"],
        "valid_row_count": quality["valid_rows"],
        "quality": quality,
        "preview": preview,
        "csv_path": str(saved_path),
    }
    save_upload_meta(meta)
    return {
        "upload_id": upload_id,
        "filename": filename,
        "quality": quality,
        "preview": preview,
    }


@app.post("/api/analyze/upload")
def analyze_upload(req: AnalyzeUploadRequest):
    meta = get_upload_meta(req.upload_id)
    if not meta:
        raise HTTPException(status_code=404, detail=f"Upload '{req.upload_id}' not found.")
    csv_path = Path(meta["csv_path"])
    if not csv_path.exists():
        raise HTTPException(status_code=404, detail="Uploaded CSV file is no longer available on disk.")

    df = pd.read_csv(csv_path)
    cfg = _get_risk_config()
    if req.alpha is not None:
        cfg.alpha = req.alpha
    if req.beta is not None:
        cfg.beta = req.beta
    if req.gamma is not None:
        cfg.gamma = req.gamma
    if req.temporal_window_minutes is not None:
        cfg.temporal_window_minutes = req.temporal_window_minutes

    baseline_df = None
    if req.use_synthetic_baseline:
        syn = generate_synthetic_datasets(SyntheticConfig(seed=42))
        baseline_df = syn["normal_df"]

    run = run_full_analysis(
        eval_df_raw=df,
        baseline_df_raw=baseline_df,
        ground_truth_accounts=None,
        entities=None,
        source_type="csv_upload",
        dataset_name=meta["filename"],
        is_simulated=False,
        risk_config=cfg,
    )
    return {
        "run_id": run["run_id"],
        "created_at": run["created_at"],
        "is_simulated": False,
        "dataset_name": run["dataset_name"],
        "summary": run["summary"],
        "stages": run["stages"],
        "alerts_count": len(run["alerts"]),
    }


@app.get("/api/samples/{kind}")
def download_sample(kind: str):
    mapping = {
        "events": SAMPLE_DIR / "simulated_security_events.csv",
        "normal": SAMPLE_DIR / "simulated_normal_baseline.csv",
        "ground_truth": SAMPLE_DIR / "simulated_ground_truth_SEPARATE.csv",
    }
    target = mapping.get(kind)
    if not target:
        raise HTTPException(status_code=404, detail="Unknown sample kind. Use events, normal, or ground_truth.")
    if not target.exists():
        generate_synthetic_datasets(SyntheticConfig(seed=42))
    return FileResponse(path=str(target), filename=target.name, media_type="text/csv")


# Serve static frontend SPA (runs natively without Node.js)
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
def serve_index():
    index_path = FRONTEND_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path))
    return {"message": "CyberGraph API is running. Frontend index.html not found."}
