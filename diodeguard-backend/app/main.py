"""
DiodeGuard Backend — FastAPI Application Entry Point

READ-ONLY TOWARD SOURCE NETWORK GUARANTEE:
DiodeGuard operates strictly inside a passive, unidirectional monitoring enclave.
No REST endpoint, WebSocket handler, or background service ever transmits packets,
probes, or acknowledgments back to the monitored source network.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database import Base, SessionLocal, engine
from app.seed import seed_database
from models import db_models  # noqa: F401 - ensures SQLAlchemy models are registered
from routes import alerts, auth, flows, models, simulator, stats
from routes.flows import _compute_live_counters
from services.ws_manager import ws_manager

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="DiodeGuard API",
    description="AI-Based Detection of Cyber Threats in Unidirectional (Data Diode) IP Traffic",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(flows.router)
app.include_router(alerts.router)
app.include_router(stats.router)
app.include_router(models.router)
app.include_router(simulator.router)


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket) -> None:
    await ws_manager.connect(websocket)
    db = SessionLocal()
    try:
        counters = _compute_live_counters(db)
        await websocket.send_json({"type": "connected", "counters": counters})
    finally:
        db.close()

    try:
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


@app.api_route("/health", methods=["GET", "HEAD"], tags=["Health"])
def health_check() -> dict:
    return {
        "status": "healthy",
        "service": "DiodeGuard",
        "mode": "real-time",
        "read_only_enclave": True,
    }
