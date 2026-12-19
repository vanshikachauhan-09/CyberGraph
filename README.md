# CyberGraph — AI-Powered Coordinated Cyber Threat Detection Using Graph Intelligence

CyberGraph is an end-to-end cybersecurity investigation prototype that detects **potentially coordinated suspicious activity** across enterprise accounts, devices, IP addresses, servers, and sensitive databases by combining:

1. **Graph Theory & Network Analysis** (`NetworkX`)
2. **Machine Learning Anomaly Detection** (`Scikit-learn` Isolation Forest)
3. **Temporal Behaviour Analysis** (`Pandas` sliding/bucketed time windows)
4. **Explainable Combined Risk Scoring** (`R = αA + βG + γT`)

> **Important Disclaimer:** CyberGraph flags suspicious patterns for **human analyst investigation**—it does not claim an attack has occurred. Risk scores are prioritization metrics (0–100), not statistically calibrated probabilities. All built-in datasets and benchmark results are **simulated** and do not establish real-world detection effectiveness.

---

## Architecture Overview

```
CyberGraph/
├── backend/
│   ├── main.py                      # FastAPI REST API + serves frontend SPA
│   ├── config.py                    # Risk weights, thresholds, CSV schema
│   ├── database.py                  # SQLite persistence (runs, alerts, uploads, config)
│   ├── pipeline.py                  # 10-stage end-to-end orchestrator
│   ├── requirements.txt
│   ├── data/
│   │   ├── generator.py             # Simulated enterprise logs (labels kept separate)
│   │   └── samples/                 # Generated sample CSVs (normal, eval, ground truth)
│   ├── preprocessing/pipeline.py    # CSV validation, normalization, dedup & preview
│   ├── graph_engine/builder.py      # Heterogeneous NetworkX graph & centrality/novelty
│   ├── ml_engine/anomaly_detector.py# Isolation Forest + feature contributions
│   ├── temporal_analysis/analyzer.py# Pandas time-window bursts & sequences
│   ├── threat_detection/coordinated.py # Multi-entity correlation & attack paths
│   ├── risk_scoring/scorer.py       # R = αA + βG + γT combined scoring
│   ├── alert_generation/generator.py# Explainable alerts with recommendations
│   └── evaluation/benchmark.py      # Rule-based vs IF-only vs CyberGraph comparison
├── frontend/
│   ├── index.html                   # Interactive React 18 SPA (zero build step)
│   ├── styles.css                   # Dark-navy SOC design system
│   ├── package.json                 # Frontend dependency manifest
│   ├── vendor/                      # Locally vendored React, HTM, Cytoscape, Chart.js, Lucide
│   └── src/
│       ├── App.js                   # Shell, nav, one-click analysis modal
│       ├── utils.js                 # API client, icon wrapper, badges, colors
│       ├── components/Charts.js     # Responsive Chart.js visualizations
│       ├── graph/NetworkGraph.js    # Interactive Cytoscape.js graph explorer
│       └── pages/Pages.js           # Dashboard, Investigations, Details, Upload, Analytics, Config
├── tests/
│   └── test_pipeline.py             # Automated pipeline & API verification tests
└── start_cybergraph.bat             # One-click Windows launcher
```

> **Note on Frontend Packaging:** Because Node.js was not installed in this environment, the React 18 UI is authored as modular ES modules using vendored libraries (`react`, `react-dom`, `htm`, `cytoscape.js`, `chart.js`, `lucide`) under `frontend/vendor/` and served directly by FastAPI. It runs offline and online with **zero build step**.

---

## Quick Start

### 1. Install Backend Dependencies
```powershell
pip install -r backend/requirements.txt
```

### 2. Run the Server
```powershell
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
Or simply double-click **`start_cybergraph.bat`**.

### 3. Open the Dashboard
Visit **http://127.0.0.1:8000** in your browser.
On first launch, CyberGraph initializes SQLite and automatically runs an initial simulated enterprise dataset (`100` employees, `150` devices, `20` servers) so the dashboard, graph, alerts, and benchmark charts are immediately live.

Click **Run CyberGraph Analysis** anytime to generate a fresh synthetic dataset and watch the full pipeline execute.

---

## Detection Methodology

### 1. Heterogeneous Graph (`G = (V, E)`)
- **Nodes:** Employees, Accounts, Devices, IP Addresses, Servers, Databases/Sensitive Resources.
- **Edges:** `logged_into`, `communicated_with`, `connected_to`, `accessed`, `owns`.
- **Algorithms:** Degree centrality, betweenness centrality, connected components, greedy modularity community detection, baseline-diff new relationship detection, and connection frequency spike ratios.
- High node degree alone is **not** treated as malicious; role-aware factors adjust admin accounts.

### 2. Behavioural ML (`IsolationForest`)
- Trains strictly on the normal baseline dataset (never sees ground-truth labels).
- Extracts 11 features per account: login frequency, off-hours ratio, hour spread, unique devices, unique servers, new relationships, failed login count/ratio, unique resources, sensitive/rare access rate, and data access volume.
- Scores are calibrated to a 0–100 scale against the baseline distribution, with per-feature z-score deviation explanations. Small datasets (`< 10` accounts) gracefully fall back to a z-score detector.

### 3. Temporal Behaviour Analysis
- Uses Pandas `Grouper` windows (configurable, default 30 min) to detect off-hours anomalies, sudden device switches, server connection bursts, and multi-step sequences (`failed login burst → success`, `login → sensitive access/export`).

### 4. Coordinated Threat Detection
- Builds a temporal-entity correlation graph over suspicious candidate events sharing pivot entities (unfamiliar shared device, external IP, sensitive server) inside a configurable window (default 45 min).
- Requires multi-signal corroboration (does not flag every graph community as an attack) and reconstructs a chronological **possible attack path**.

### 5. Combined Risk Scoring
`R = α·A + β·G + γ·T` (defaults: `α = 0.40`, `β = 0.35`, `γ = 0.25`, configurable in **Risk Configuration**).

### 6. Honest Model Evaluation
Compares three detectors on the exact same separated ground-truth account set:
1. **Rule-Based Baseline** (static thresholds)
2. **Isolation Forest Only** (`A ≥ threshold`)
3. **CyberGraph (Graph + ML + Temporal)** (`R ≥ threshold` with corroboration)

Reports actual measured Precision, Recall, F1-score, False Positive Rate, Confusion Matrix, and per-scenario recall.

---

## REST API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Health check & latest run status |
| `GET` | `/api/dashboard` | Full KPIs, analytics, alerts, evaluation, config |
| `GET` | `/api/graph` | Filtered Cytoscape.js graph payload |
| `GET` | `/api/alerts` | List/filter investigation alerts |
| `GET` | `/api/alerts/{id}` | Full explainable alert details |
| `PATCH` | `/api/alerts/{id}/status` | Update triage status & analyst notes |
| `POST` | `/api/analyze/demo` | Generate fresh synthetic data & run pipeline |
| `POST` | `/api/upload/csv` | Validate, clean, deduplicate & preview CSV |
| `POST` | `/api/analyze/upload` | Run CyberGraph pipeline on validated CSV |
| `GET/PUT` | `/api/config` | View/update risk weights & window settings |
| `GET` | `/api/samples/{kind}` | Download sample `events`, `normal`, or `ground_truth` CSV |

---

## Running Tests
```powershell
python -m pytest tests/test_pipeline.py -v
```
