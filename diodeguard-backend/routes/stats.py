from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.security import get_current_user
from models.db_models import Alert, Flow, User
from models.schemas import StatsSummaryOut, TimeseriesPointOut

router = APIRouter(prefix="/stats", tags=["Stats"])


@router.get("/summary", response_model=StatsSummaryOut)
def get_summary(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> StatsSummaryOut:
    total_flows = db.query(func.count(Flow.id)).scalar() or 0
    total_alerts = db.query(func.count(Alert.id)).scalar() or 0
    active_alerts = db.query(func.count(Alert.id)).filter(Alert.status != "resolved").scalar() or 0
    critical_alerts = (
        db.query(func.count(Alert.id))
        .filter(Alert.severity == "Critical", Alert.status != "resolved")
        .scalar()
        or 0
    )
    avg_latency = db.query(func.avg(Flow.detection_latency_ms)).scalar() or 0.0

    type_rows = (
        db.query(Alert.threat_type, func.count(Alert.id))
        .group_by(Alert.threat_type)
        .all()
    )
    alerts_by_type: Dict[str, int] = {t: int(c) for t, c in type_rows}

    sev_rows = (
        db.query(Alert.severity, func.count(Alert.id))
        .group_by(Alert.severity)
        .all()
    )
    alerts_by_severity: Dict[str, int] = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for sev, count in sev_rows:
        alerts_by_severity[sev] = int(count)

    return StatsSummaryOut(
        total_flows=int(total_flows),
        total_alerts=int(total_alerts),
        active_alerts=int(active_alerts),
        critical_alerts=int(critical_alerts),
        avg_detection_latency_ms=round(float(avg_latency), 2),
        alerts_by_type=alerts_by_type,
        alerts_by_severity=alerts_by_severity,
        read_only_enclave=True,
    )


@router.get("/timeseries", response_model=List[TimeseriesPointOut])
def get_timeseries(
    minutes: int = Query(15, ge=5, le=120),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[TimeseriesPointOut]:
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = now - timedelta(minutes=minutes - 1)

    flows = db.query(Flow.timestamp).filter(Flow.timestamp >= start).all()
    alerts = db.query(Alert.timestamp).filter(Alert.timestamp >= start).all()

    flow_buckets: Dict[str, int] = defaultdict(int)
    alert_buckets: Dict[str, int] = defaultdict(int)

    for (ts,) in flows:
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        flow_buckets[ts.replace(second=0, microsecond=0).isoformat()] += 1

    for (ts,) in alerts:
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        alert_buckets[ts.replace(second=0, microsecond=0).isoformat()] += 1

    series: List[TimeseriesPointOut] = []
    for i in range(minutes):
        bucket_dt = start + timedelta(minutes=i)
        key = bucket_dt.isoformat()
        series.append(
            TimeseriesPointOut(
                bucket=key,
                flows=flow_buckets.get(key, 0),
                alerts=alert_buckets.get(key, 0),
            )
        )
    return series
