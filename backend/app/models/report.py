"""
Report model for generated security reports
"""
from datetime import datetime
from sqlalchemy import Column, String, DateTime, Text, JSON, Enum, Boolean
from sqlalchemy.dialects.postgresql import UUID
import uuid
import enum
from app.db.session import Base


class ReportType(str, enum.Enum):
    """Report type"""
    THREAT_SUMMARY = "threat_summary"
    INVESTIGATION_REPORT = "investigation_report"
    ALERT_SUMMARY = "alert_summary"
    EXECUTIVE_SUMMARY = "executive_summary"
    INCIDENT_RESPONSE = "incident_response"
    COMPLIANCE = "compliance"
    CUSTOM = "custom"


class ReportFormat(str, enum.Enum):
    """Report format"""
    PDF = "pdf"
    HTML = "html"
    JSON = "json"
    MARKDOWN = "markdown"


class Report(Base):
    """Security report model"""

    __tablename__ = "reports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    report_type = Column(Enum(ReportType), nullable=False, index=True)
    format = Column(Enum(ReportFormat), default=ReportFormat.PDF)

    # Report content
    content = Column(Text)  # Main report content
    executive_summary = Column(Text)  # Executive summary
    findings = Column(JSON)  # Key findings
    recommendations = Column(JSON)  # Recommendations

    # Time range
    start_date = Column(DateTime, nullable=False)
    end_date = Column(DateTime, nullable=False)

    # Related entities
    alert_ids = Column(JSON)  # Related alerts
    investigation_ids = Column(JSON)  # Related investigations

    # Statistics
    metrics = Column(JSON)  # Report metrics and statistics

    # MITRE ATT&CK coverage
    techniques_covered = Column(JSON)
    tactics_covered = Column(JSON)

    # File information
    file_path = Column(String(1000))  # Path to generated file
    file_size = Column(String(50))  # File size

    # Generation info
    generated_by = Column(UUID(as_uuid=True), nullable=False)
    generation_time_seconds = Column(String(50))
    model_used = Column(String(100))

    # Sharing and access
    is_public = Column(Boolean, default=False)
    shared_with = Column(JSON)  # List of user IDs with access

    # Metadata
    tags = Column(JSON)
    report_metadata = Column(JSON)

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def __repr__(self):
        return f"<Report {self.title} - {self.report_type}>"
