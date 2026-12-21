import asyncio
from datetime import datetime, timedelta, timezone
import math
from typing import Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.security import get_current_user
from models.db_models import Alert, Flow, User
from models.schemas import FlowIngestRequest, FlowOut, PaginatedFlowsOut
from services.detection_engine import detection_engine
from services.sliding_window import sliding_window
from services.ws_manager import ws_manager

settings = get_settings()
router = APIRouter(prefix="/flows", tags=["Flows"])


def _compute_live_counters(db: Session) -> dict:
    total_flows = db.query(func.count(Flow.id)).scalar() or 0
    active_alerts = db.query(func.count(Alert.id)).filter(Alert.status != "resolved").scalar() or 0
    critical_alerts = (
        db.query(func.count(Alert.id))
        .filter(Alert.severity == "Critical", Alert.status != "resolved")
        .scalar()
        or 0
    )
    avg_latency = db.query(func.avg(Flow.detection_latency_ms)).scalar() or 0.0
    return {
        "total_flows": int(total_flows),
        "active_alerts": int(active_alerts),
        "critical_alerts": int(critical_alerts),
        "avg_detection_latency_ms": round(float(avg_latency), 2),
    }


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
async def ingest_real_flow(
    payload: FlowIngestRequest,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    db: Session = Depends(get_db),
) -> dict:
    """Ingest a real unidirectional flow from the live capture agent and score it with the 6 ML models."""
    if not x_api_key or x_api_key != settings.ingest_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key",
        )

    ts = payload.timestamp or datetime.now(timezone.utc)
    raw = payload.model_dump()
    raw["timestamp"] = ts

    window_stats = sliding_window.record_and_stats(
        source_ip=payload.source_ip,
        destination_port=payload.destination_port,
        inter_arrival_time=payload.inter_arrival_time,
    )

    result = detection_engine.evaluate(raw, window_stats)

    flow = Flow(
        timestamp=ts,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        destination_port=payload.destination_port,
        protocol=payload.protocol,
        packet_count=payload.packet_count,
        avg_packet_size=payload.avg_packet_size,
        inter_arrival_time=payload.inter_arrival_time,
        entropy=payload.entropy,
        ja3_fingerprint=payload.ja3_fingerprint,
        predicted_label=result.predicted_label,
        confidence=result.confidence,
        severity=result.severity,
        port_entropy_60s=float(window_stats["port_entropy_60s"]),
        beaconing_cv_60s=float(window_stats["beaconing_cv_60s"]),
        beaconing_flagged=bool(window_stats["beaconing_flagged"]),
        detection_latency_ms=result.detection_latency_ms,
    )
    db.add(flow)
    db.commit()
    db.refresh(flow)

    alert_payload = None
    if result.predicted_label != "Normal":
        alert = Alert(
            flow_id=flow.id,
            timestamp=flow.timestamp,
            threat_type=result.predicted_label,
            model_name=result.model_name,
            confidence=result.confidence,
            severity=result.severity,
            status="open",
            source_ip=flow.source_ip,
            destination_ip=flow.destination_ip,
            destination_port=flow.destination_port,
            protocol=flow.protocol,
            port_entropy_60s=flow.port_entropy_60s,
            beaconing_cv_60s=flow.beaconing_cv_60s,
            beaconing_flagged=flow.beaconing_flagged,
            summary=result.summary,
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        alert_payload = {
            "id": alert.id,
            "flow_id": alert.flow_id,
            "timestamp": alert.timestamp.isoformat(),
            "threat_type": alert.threat_type,
            "model_name": alert.model_name,
            "confidence": alert.confidence,
            "severity": alert.severity,
            "status": alert.status,
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "destination_port": alert.destination_port,
            "protocol": alert.protocol,
            "port_entropy_60s": alert.port_entropy_60s,
            "beaconing_cv_60s": alert.beaconing_cv_60s,
            "beaconing_flagged": alert.beaconing_flagged,
            "summary": alert.summary,
        }

    counters = _compute_live_counters(db)

    await ws_manager.broadcast(
        {
            "type": "flow_event",
            "counters": counters,
            "flow": {
                "id": flow.id,
                "timestamp": flow.timestamp.isoformat(),
                "source_ip": flow.source_ip,
                "destination_ip": flow.destination_ip,
                "destination_port": flow.destination_port,
                "protocol": flow.protocol,
                "predicted_label": flow.predicted_label,
                "severity": flow.severity,
                "confidence": flow.confidence,
            },
            "alert": alert_payload,
        }
    )

    if alert_payload and settings.alert_webhook_url and alert_payload["severity"] in ("High", "Critical"):
        asyncio.create_task(_send_webhook_notification(alert_payload))

    return {"flow_id": flow.id, "predicted_label": flow.predicted_label, "alert": alert_payload}


async def _send_webhook_notification(alert_payload: dict) -> None:
    """Non-blocking SIEM/SOAR webhook dispatch for High/Critical alerts."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(
                settings.alert_webhook_url,
                json={
                    "service": "DiodeGuard",
                    "event": "threat_detected",
                    "alert": alert_payload,
                },
            )
    except Exception:
        pass


@router.get("", response_model=PaginatedFlowsOut)
def list_flows(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    label: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    minutes: Optional[int] = Query(None, ge=1, le=10080),
    search: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> PaginatedFlowsOut:
    query = db.query(Flow)

    if label and label.lower() != "all":
        query = query.filter(Flow.predicted_label == label)
    if severity and severity.lower() != "all":
        query = query.filter(Flow.severity == severity)
    if minutes is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        query = query.filter(Flow.timestamp >= cutoff)
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            (Flow.source_ip.ilike(like))
            | (Flow.destination_ip.ilike(like))
            | (Flow.protocol.ilike(like))
        )

    total = query.count()
    total_pages = max(1, math.ceil(total / page_size))
    items = (
        query.order_by(Flow.timestamp.desc(), Flow.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return PaginatedFlowsOut(
        items=[FlowOut.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
