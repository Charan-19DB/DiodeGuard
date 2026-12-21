# DiodeGuard 🛡️

**AI-Based Detection of Cyber Threats in Unidirectional (Data Diode) IP Traffic**

DiodeGuard is a real-time cybersecurity monitoring platform built with **FastAPI + PostgreSQL/SQLite** on the backend and **React (Vite) + Tailwind CSS + Recharts** on the frontend. It captures live one-way IP traffic via a passive network agent (`live_agent.py`), computes 60-second per-source-IP sliding-window telemetry (Shannon port entropy & beaconing regularity $CV = \sigma/\mu$), scores flows across **six trained scikit-learn ML models**, and streams live alerts to the SOC dashboard over WebSockets.

> **Read-Only Toward Source Network:** DiodeGuard operates strictly inside a passive monitoring enclave. No endpoint, WebSocket handler, or background service ever transmits packets, probes, or acknowledgments back to the monitored source network.

---

## Live Deployment URLs

| Service | URL | Notes |
| :--- | :--- | :--- |
| **Backend API (Render)** | `https://diodeguard-fnih.onrender.com` | FastAPI + 6 verified ML models |
| **API Docs (Swagger)** | `https://diodeguard-fnih.onrender.com/docs` | Interactive OpenAPI docs |
| **Health Endpoint** | `https://diodeguard-fnih.onrender.com/health` | Supports `GET` & `HEAD` (UptimeRobot) |
| **WebSocket Stream** | `wss://diodeguard-fnih.onrender.com/ws/alerts` | Real-time alert & counter push |
| **Frontend (Vercel)** | `https://<your-vercel-app>.vercel.app` | React + Tailwind SOC Dashboard |

---

## Key Features & Architecture

- **Backend (`diodeguard-backend/`):** Python 3.11+, FastAPI, SQLAlchemy, PostgreSQL (`psycopg` / Neon) or SQLite, JWT + RBAC (`admin` / `analyst`), WebSockets (`/ws/alerts`), `scikit-learn==1.7.2`, `joblib`, `pandas`, `numpy`.
- **Bounded 60s Sliding Window:** In-memory per-source-IP tracker with automatic stale-IP pruning (>5,000 IPs) for 24/7 operation.
- **SIEM / SOAR Webhook Dispatch:** Optional `ALERT_WEBHOOK_URL` sends non-blocking async notifications for `High` and `Critical` alerts.
- **Frontend (`diodeguard-frontend/`):** React 18, Vite, Tailwind CSS (light & deep-navy dark theme), Recharts, `lucide-react`, React Router, local-timezone timestamps, Unidirectional Data Diode topology bar, and **Export CSV** on the Alerts page.
- **Live Capture (`diodeguard-backend/live_agent.py`):** Scapy + Npcap/libpcap packet capture agent streaming real flow telemetry to `POST /flows/ingest`.
- **Panel & Viva Prep:** See [`DiodeGuard_Panel_QA_Guide.pdf`](./DiodeGuard_Panel_QA_Guide.pdf) for theoretical, ML, and practical Q&A.

---

## Detection Models

| Model | Algorithm | Benchmark Dataset | F1-Score |
| :--- | :--- | :--- | :---: |
| **DDoS** | Random Forest Classifier | CICIDS2017 DDoS | **0.9989** |
| **Botnet C2** | Random Forest + 60s Window | CICIDS2017 Botnet | **0.9714** |
| **DGA** | Lexical Random Forest | DGA Domains Dataset | **0.8714** |
| **Encrypted Malware** | Random Forest + JA3/TLS | Malware Detection Dataset | **1.0000** |
| **Reconnaissance** | Random Forest Classifier | CICIDS2017 PortScan | **0.9988** |
| **Data Exfiltration** | Random Forest Classifier | UNSW-NB15 | **0.9264** |

---

## Folder Structure

```text
DiodeGuard/
├── diodeguard-backend/
│   ├── app/             # config, database, security (JWT/RBAC), seed, FastAPI main
│   ├── ml_models/       # 6 trained .joblib models, SHA-256 hashes, eval_report.json
│   ├── models/          # SQLAlchemy ORM models & Pydantic schemas
│   ├── routes/          # auth, flows (+ /flows/ingest), alerts, stats, models
│   ├── services/        # 60s sliding window, real ML engine, WebSocket manager
│   ├── live_agent.py    # real-time Scapy/Npcap packet capture collector
│   └── requirements.txt
├── diodeguard-frontend/
│   ├── src/
│   │   ├── api/         # REST client & local-timezone formatters
│   │   ├── components/  # Layout, StatCard, SeverityBadge, AlertDetailDrawer
│   │   ├── hooks/       # WebSocket & theme hooks
│   │   └── pages/       # Login, Dashboard, Alerts (with CSV export), Flows, Models
│   ├── vercel.json
│   └── package.json
├── diodeguard-ml/       # dataset preparation & model training scripts
├── DiodeGuard_Panel_QA_Guide.pdf
├── render.yaml          # Render backend deployment config
└── README.md
```

---

## Local Development Setup

### 1. Backend
```powershell
cd diodeguard-backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
- **Default Accounts:** `admin` / `admin123` and `analyst` / `analyst123`

### 2. Frontend
```powershell
cd diodeguard-frontend
npm install
npm run dev
```
Open **`http://localhost:5173`**.

### 3. Live Network Capture Agent (Real Traffic)
Install **[Npcap](https://npcap.com/#download)** on Windows (check *"Install Npcap in WinPcap API-compatible Mode"*), then run in **Administrator PowerShell**:
```powershell
cd diodeguard-backend
pip install scapy httpx python-dotenv
$env:DIODEGUARD_BACKEND_URL="https://diodeguard-fnih.onrender.com"
$env:INGEST_API_KEY="diodeguard-live-ingest-secret-2026"
python live_agent.py
```

### 4. Auto-Start Live Agent on Windows Login (Optional)
Run once in **Administrator PowerShell**:
```powershell
$action = New-ScheduledTaskAction -Execute "D:\Projects\DiodeGuard\diodeguard-backend\.venv\Scripts\pythonw.exe" -Argument "D:\Projects\DiodeGuard\diodeguard-backend\live_agent.py" -WorkingDirectory "D:\Projects\DiodeGuard\diodeguard-backend"
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERNAME" -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName "DiodeGuardLiveAgent" -Action $action -Trigger $trigger -Principal $principal -Force
Start-ScheduledTask -TaskName "DiodeGuardLiveAgent"
```

---

## Cloud Deployment (Free Tier)

- **Backend:** Deployed on **Render** (`Root Directory: diodeguard-backend`, `Start Command: uvicorn app.main:app --host 0.0.0.0 --port $PORT`).
- **Database:** **Neon PostgreSQL** (`DATABASE_URL` set in Render Environment Variables).
- **Frontend:** Deployed on **Vercel** (`Root Directory: diodeguard-frontend`, `VITE_API_URL` & `VITE_WS_URL` pointing to Render).
- **Keep-Alive:** **UptimeRobot** HTTP(S) monitor pinging `https://diodeguard-fnih.onrender.com/health` every 5 minutes.
