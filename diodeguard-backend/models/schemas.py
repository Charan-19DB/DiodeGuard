from datetime import datetime, timezone
from typing import Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


def _ensure_utc(v: Optional[datetime]) -> Optional[datetime]:
    if isinstance(v, datetime) and v.tzinfo is None:
        return v.replace(tzinfo=timezone.utc)
    return v


class LoginRequest(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    id: int
    username: str
    full_name: str
    role: str
    is_active: bool

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class FlowIngestRequest(BaseModel):
    timestamp: Optional[datetime] = None
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str = "TCP"
    packet_count: int = 1
    avg_packet_size: float = 64.0
    packet_size_std: float = 0.0
    flow_duration: float = 0.1
    packets_per_sec: float = 1.0
    bytes_per_sec: float = 64.0
    syn_ratio: float = 0.0
    udp_ratio: float = 0.0
    icmp_ratio: float = 0.0
    inter_arrival_time: float = 0.1
    entropy: float = 0.0
    ja3_fingerprint: str = "00000000000000000000000000000000"
    dns_domain: Optional[str] = None
    rst_ratio: float = 0.0
    syn_no_ack_ratio: float = 0.0


class FlowOut(BaseModel):
    id: int
    timestamp: datetime
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    packet_count: int
    avg_packet_size: float
    inter_arrival_time: float
    entropy: float
    ja3_fingerprint: str
    predicted_label: str
    confidence: float
    severity: str
    port_entropy_60s: float
    beaconing_cv_60s: float
    beaconing_flagged: bool
    detection_latency_ms: float

    @field_validator("timestamp", mode="after")
    @classmethod
    def _tz_timestamp(cls, v: datetime) -> datetime:
        return _ensure_utc(v) or v

    model_config = {"from_attributes": True}


class PaginatedFlowsOut(BaseModel):
    items: List[FlowOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class AlertOut(BaseModel):
    id: int
    flow_id: int
    timestamp: datetime
    threat_type: str
    model_name: str
    confidence: float
    severity: str
    status: str
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    port_entropy_60s: float
    beaconing_cv_60s: float
    beaconing_flagged: bool
    summary: str
    acknowledged_by: Optional[str] = None
    updated_at: Optional[datetime] = None
    flow: Optional[FlowOut] = None

    @field_validator("timestamp", "updated_at", mode="after")
    @classmethod
    def _tz_alert_dates(cls, v: Optional[datetime]) -> Optional[datetime]:
        return _ensure_utc(v)

    model_config = {"from_attributes": True}


class AlertUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(acknowledged|resolved|open)$")


class StatsSummaryOut(BaseModel):
    total_flows: int
    total_alerts: int
    active_alerts: int
    critical_alerts: int
    avg_detection_latency_ms: float
    alerts_by_type: Dict[str, int]
    alerts_by_severity: Dict[str, int]
    read_only_enclave: bool = True


class TimeseriesPointOut(BaseModel):
    bucket: str
    flows: int
    alerts: int


class ModelInfoOut(BaseModel):
    id: str
    name: str
    threat_type: str
    algorithm: str
    status: str
    precision: float
    recall: float
    f1_score: float
    integrity: str
    description: str
