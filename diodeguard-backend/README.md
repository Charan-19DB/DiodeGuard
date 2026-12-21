# DiodeGuard — FastAPI Backend

Real-time AI threat detection API for unidirectional IP traffic.

## Features
- **Real ML Inference:** Loads 6 verified `.joblib` Random Forest models (`ml_models/`) with SHA-256 checksum validation.
- **Live Flow Ingestion:** `POST /flows/ingest` (secured by `X-API-Key`) for `live_agent.py` (Scapy + Npcap).
- **60s Sliding Window:** Bounded in-memory per-source-IP tracker computing Shannon port entropy and beaconing regularity ($CV = \sigma/\mu$).
- **WebSockets & Notifications:** `/ws/alerts` real-time push + optional `ALERT_WEBHOOK_URL` for `High`/`Critical` alerts.
- **Database:** Neon PostgreSQL (`psycopg` / `psycopg2`) or SQLite (`sqlite:///./diodeguard.db`) via SQLAlchemy.
- **Auth & RBAC:** JWT login (`admin` / `admin123`, `analyst` / `analyst123`).

## Live Deployment (Render)
- **API & Swagger Docs:** `https://diodeguard-fnih.onrender.com/docs`
- **Health Check (`GET`/`HEAD`):** `https://diodeguard-fnih.onrender.com/health`
- **WebSocket:** `wss://diodeguard-fnih.onrender.com/ws/alerts`

## Local Setup & Run
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

## Live Packet Capture Agent
```powershell
pip install scapy httpx python-dotenv
$env:DIODEGUARD_BACKEND_URL="https://diodeguard-fnih.onrender.com"
$env:INGEST_API_KEY="diodeguard-live-ingest-secret-2026"
python live_agent.py
```
