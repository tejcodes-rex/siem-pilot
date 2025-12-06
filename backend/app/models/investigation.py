"""
Investigation model for security investigations
"""
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Text, JSON, Enum
from sqlalchemy.dialects.postgresql import UUID
import uuid
import enum
from app.db.session import Base


class InvestigationStatus(str, enum.Enum):
    """Investigation status"""
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING_INFO = "pending_info"
    RESOLVED = "resolved"
    CLOSED = "closed"


class InvestigationPriority(str, enum.Enum):
    """Investigation priority"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Investigation(Base):
    """Security investigation model"""

    __tablename__ = "investigations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    status = Column(Enum(InvestigationStatus), default=InvestigationStatus.OPEN, index=True)
    priority = Column(Enum(InvestigationPriority), default=InvestigationPriority.MEDIUM)

    # Assignment
    created_by = Column(UUID(as_uuid=True), nullable=True)
    assigned_to = Column(UUID(as_uuid=True), nullable=True)

    # Related alerts
    alert_ids = Column(JSON)  # List of related alert IDs

    # Investigation timeline
    timeline = Column(JSON)  # Chronological events in investigation

    # Evidence and findings
    evidence = Column(JSON)  # Collected evidence
    findings = Column(Text)
    root_cause = Column(Text)

    # AI-assisted analysis
    ai_summary = Column(Text)
    ai_recommendations = Column(JSON)
    conversation_history = Column(JSON)  # Chat history with AI assistant

    # MITRE ATT&CK mapping
    techniques = Column(JSON)  # List of MITRE techniques identified
    tactics = Column(JSON)  # List of MITRE tactics

    # Actions taken
    actions_taken = Column(JSON)
    remediation_steps = Column(Text)

    # Metadata
    tags = Column(JSON)
    investigation_metadata = Column(JSON)

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    closed_at = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<Investigation {self.title} - {self.status}>"
