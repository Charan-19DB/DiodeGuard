from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="analyst")  # admin | analyst
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=_utcnow)


class Flow(Base):
    __tablename__ = "flows"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True, default=_utcnow)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False)
    destination_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)
    packet_count = Column(Integer, nullable=False)
    avg_packet_size = Column(Float, nullable=False)
    inter_arrival_time = Column(Float, nullable=False)
    entropy = Column(Float, nullable=False)
    ja3_fingerprint = Column(String(64), nullable=False)

    predicted_label = Column(String(64), nullable=False, index=True, default="Normal")
    confidence = Column(Float, nullable=False, default=0.95)
    severity = Column(String(20), nullable=False, index=True, default="Low")
    port_entropy_60s = Column(Float, nullable=False, default=0.0)
    beaconing_cv_60s = Column(Float, nullable=False, default=1.0)
    beaconing_flagged = Column(Boolean, nullable=False, default=False)
    detection_latency_ms = Column(Float, nullable=False, default=12.0)

    alerts = relationship("Alert", back_populates="flow", cascade="all, delete-orphan")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(Integer, ForeignKey("flows.id"), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True, default=_utcnow)
    threat_type = Column(String(64), nullable=False, index=True)
    model_name = Column(String(100), nullable=False)
    confidence = Column(Float, nullable=False)
    severity = Column(String(20), nullable=False, index=True)
    status = Column(String(24), nullable=False, index=True, default="open")
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False)
    destination_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)
    port_entropy_60s = Column(Float, nullable=False, default=0.0)
    beaconing_cv_60s = Column(Float, nullable=False, default=1.0)
    beaconing_flagged = Column(Boolean, nullable=False, default=False)
    summary = Column(Text, nullable=False)
    acknowledged_by = Column(String(64), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=True)

    flow = relationship("Flow", back_populates="alerts")
