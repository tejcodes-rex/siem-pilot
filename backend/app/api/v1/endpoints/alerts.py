"""
Alerts endpoints
"""
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel
from datetime import datetime
from sqlalchemy import select, desc
from app.services.threat_detection_service import ThreatDetectionService
from app.services.demo_data_service import demo_service
from app.core.security import get_current_user_optional
from app.db.session import get_db
from app.models.alert import Alert, AlertSeverity, AlertStatus
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter()


class AlertResponse(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    status: str
    threat_score: int
    created_at: datetime
    source: Optional[str] = None
    timestamp: Optional[datetime] = None

    class Config:
        from_attributes = True


class AlertListResponse(BaseModel):
    total: int
    alerts: List[AlertResponse]


@router.get("/", response_model=AlertListResponse)
async def get_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity"),
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(100, description="Maximum number of alerts"),
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Get list of security alerts from database or demo data
    Mode is determined by user preference (is_demo_mode)
    """
    # Check if user is in demo mode
    is_demo_mode = current_user.get("is_demo_mode", True)

    # Return demo data if in demo mode
    if is_demo_mode:
        demo_alerts = demo_service.get_demo_alerts(limit=limit)

        # Apply filters to demo data
        if severity:
            demo_alerts = [a for a in demo_alerts if a["severity"].lower() == severity.lower()]
        if status:
            demo_alerts = [a for a in demo_alerts if a["status"].lower() == status.lower()]

        return {
            "total": len(demo_alerts),
            "alerts": demo_alerts
        }

    # Real mode - fetch from database
    # Build query
    query = select(Alert).order_by(desc(Alert.created_at)).limit(limit)

    # Apply filters
    if severity:
        query = query.where(Alert.severity == severity)
    if status:
        query = query.where(Alert.status == status)

    # Execute query
    result = await db.execute(query)
    alerts_db = result.scalars().all()

    # Convert to response format
    alerts = [
        {
            "id": str(alert.id),
            "title": alert.title,
            "description": alert.description or "",
            "severity": alert.severity.value,
            "status": alert.status.value,
            "threat_score": alert.threat_score or 0,
            "created_at": alert.created_at,
            "source": alert.source_ip,
            "timestamp": alert.created_at
        }
        for alert in alerts_db
    ]

    return {
        "total": len(alerts),
        "alerts": alerts
    }


@router.get("/{alert_id}")
async def get_alert(
    alert_id: str,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Get specific alert details
    """
    # In a real implementation, query database
    return {
        "id": alert_id,
        "title": "Sample Alert",
        "description": "This is a sample alert",
        "severity": "medium",
        "status": "open",
        "threat_score": 70,
        "created_at": datetime.utcnow(),
        "details": {
            "source_ip": "192.168.1.100",
            "destination_ip": "10.0.0.5",
            "event_count": 10
        }
    }


@router.post("/detect")
async def detect_threats(
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Run threat detection on recent logs
    """
    detection_service = ThreatDetectionService()
    await detection_service.initialize()

    try:
        # Detect anomalies in last 24 hours
        anomalies = await detection_service.detect_anomalies(lookback_hours=24)

        return {
            "detected_threats": len(anomalies),
            "anomalies": anomalies
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        await detection_service.close()


@router.patch("/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    status: str,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Update alert status
    """
    # In a real implementation, update database
    return {
        "id": alert_id,
        "status": status,
        "updated_at": datetime.utcnow()
    }
