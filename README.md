# DiodeGuard 🛡️

**AI-Based Detection of Cyber Threats in Unidirectional (Data Diode) IP Traffic**

DiodeGuard is a full-stack cybersecurity monitoring dashboard built with **FastAPI + SQLite** on the backend and **React (Vite) + Tailwind CSS + Recharts** on the frontend. It simulates live unidirectional IP flows, tracks 60-second per-source-IP sliding-window telemetry (Shannon port entropy & beaconing CV), scores traffic across six AI threat models, and streams live alerts to the dashboard via WebSockets.

> **Read-Only Toward Source Network:** DiodeGuard operates strictly inside a passive monitoring enclave. No endpoint or background task ever sends packets, probes, or acknowledgments back to the monitored source network.

---

## Folder Structure

```text
DiodeGuard/
├── diodeguard-backend/
│   ├── app/          # config, database, security (JWT/RBAC), seed, FastAPI main
│   ├── models/       # SQLAlchemy ORM models & Pydantic schemas
│   ├── routes/       # auth, flows, alerts, stats, models, simulator
│   ├── services/     # 60s sliding window, 6-model detection engine, WebSocket manager
│   ├── simulator/    # background 1-way flow simulator (every 1-2s)
│   └── requirements.txt
├── diodeguard-frontend/
│   ├── src/
│   │   ├── api/      # REST client & auth helpers
│   │   ├── components/
│   │   ├── hooks/    # WebSocket & theme hooks
│   │   └── pages/    # Login, Dashboard, Alerts, Flows, Models, Simulator
│   └── package.json
└── README.md
```

---

## 1. Install & Run the Backend

```powershell
cd diodeguard-backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

*(On macOS/Linux, activate the virtual environment with `source .venv/bin/activate`.)*

- **API & Swagger Docs:** `http://localhost:8000/docs`
- **WebSocket Stream:** `ws://localhost:8000/ws/alerts`
- **Seeded Demo Accounts:**
  - **Admin:** `admin` / `admin123`
  - **Analyst:** `analyst` / `analyst123`

---

## 2. Install & Run the Frontend

Open a second terminal:

```powershell
cd diodeguard-frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser and sign in with **`admin` / `admin123`**.  
The dashboard immediately displays live, changing traffic, charts, and WebSocket alerts with no extra setup.
