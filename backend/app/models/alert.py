"""
Alert model for security alerts
"""
from datetime import datetime
from sqlalchemy import Column, String, Integer, DateTime, Boolean, Text, JSON, Enum
from sqlalchemy.dialects.postgresql import UUID
import uuid
import enum
from app.db.session import Base


class AlertSeverity(str, enum.Enum):
    """Alert severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AlertStatus(str, enum.Enum):
    """Alert status"""
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"
    CLOSED = "closed"


class Alert(Base):
    """Security alert model"""

    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    severity = Column(Enum(AlertSeverity), nullable=False, index=True)
    status = Column(Enum(AlertStatus), default=AlertStatus.OPEN, index=True)

    # Detection information
    rule_id = Column(String(255), index=True)
    rule_name = Column(String(500))
    technique_id = Column(String(50), index=True)  # MITRE ATT&CK technique
    tactic = Column(String(100))  # MITRE ATT&CK tactic

    # Threat score (0-100)
    threat_score = Column(Integer, default=0)

    # Source information
    source_ip = Column(String(45), index=True)
    source_hostname = Column(String(255))
    destination_ip = Column(String(45), index=True)
    destination_hostname = Column(String(255))
    username = Column(String(255), index=True)

    # Event details
    event_count = Column(Integer, default=1)
    first_seen = Column(DateTime, nullable=False, index=True)
    last_seen = Column(DateTime, nullable=False)

    # Additional metadata
    alert_metadata = Column(JSON)
    raw_events = Column(JSON)  # Store related log entries

    # Assignment and tracking
    assigned_to = Column(UUID(as_uuid=True), nullable=True)
    investigation_id = Column(UUID(as_uuid=True), nullable=True, index=True)

    # AI analysis
    ai_analysis = Column(Text)
    ai_recommendation = Column(Text)

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)

    # Notification flags
    notified = Column(Boolean, default=False)

    def __repr__(self):
        return f"<Alert {self.title} - {self.severity}>"
