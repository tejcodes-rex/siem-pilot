"""
Log entry model for tracking log metadata in PostgreSQL
(Actual logs are stored in Elasticsearch)
"""
from datetime import datetime
from sqlalchemy import Column, String, Integer, DateTime, JSON
from sqlalchemy.dialects.postgresql import UUID
import uuid
from app.db.session import Base


class LogEntry(Base):
    """
    Log entry metadata model
    Note: Full log data is stored in Elasticsearch for better search performance
    """

    __tablename__ = "log_entries"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Elasticsearch reference
    es_index = Column(String(255), nullable=False, index=True)
    es_document_id = Column(String(255), nullable=False, index=True)

    # Log metadata
    source = Column(String(255), nullable=False, index=True)  # syslog, wazuh, etc
    log_type = Column(String(100), index=True)  # auth, firewall, application, etc
    hostname = Column(String(255), index=True)
    severity = Column(String(50), index=True)

    # Quick access fields
    timestamp = Column(DateTime, nullable=False, index=True)
    message_preview = Column(String(500))  # First 500 chars for quick view

    # Processing metadata
    parsed = Column(JSON)  # Quick parsed fields for common access
    normalized = Column(JSON)  # Normalized fields

    # Enrichment
    enriched = Column(JSON)  # Threat intel, geolocation, etc.

    # Statistics
    ingestion_time = Column(DateTime, default=datetime.utcnow)
    processing_time_ms = Column(Integer)  # Processing time in milliseconds

    # Indexing
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f"<LogEntry {self.source} - {self.timestamp}>"
