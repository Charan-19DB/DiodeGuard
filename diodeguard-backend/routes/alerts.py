from datetime import datetime, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.security import get_current_user
from models.db_models import Alert, User
from models.schemas import AlertOut, AlertUpdateRequest
from services.ws_manager import ws_manager

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=List[AlertOut])
def list_alerts(
    threat_type: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    search: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[AlertOut]:
    query = db.query(Alert).options(joinedload(Alert.flow))

    if threat_type and threat_type.lower() != "all":
        query = query.filter(Alert.threat_type == threat_type)
    if severity and severity.lower() != "all":
        query = query.filter(Alert.severity == severity)
    if status_filter and status_filter.lower() != "all":
        query = query.filter(Alert.status == status_filter)
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            (Alert.source_ip.ilike(like))
            | (Alert.destination_ip.ilike(like))
            | (Alert.threat_type.ilike(like))
            | (Alert.summary.ilike(like))
        )

    alerts = query.order_by(Alert.timestamp.desc(), Alert.id.desc()).limit(limit).all()
    return [AlertOut.model_validate(a) for a in alerts]


@router.patch("/{alert_id}", response_model=AlertOut)
async def update_alert_status(
    alert_id: int,
    payload: AlertUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AlertOut:
    alert = db.query(Alert).options(joinedload(Alert.flow)).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found",
        )

    alert.status = payload.status
    alert.acknowledged_by = current_user.username
    alert.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(alert)

    await ws_manager.broadcast(
        {
            "type": "alert_updated",
            "alert_id": alert.id,
            "status": alert.status,
            "acknowledged_by": alert.acknowledged_by,
        }
    )

    return AlertOut.model_validate(alert)
