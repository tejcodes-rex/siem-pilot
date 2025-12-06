"""
Investigations endpoints
"""
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel
from datetime import datetime
from sqlalchemy import select, desc
from app.core.security import get_current_user_optional
from app.db.session import get_db
from app.models.investigation import Investigation, InvestigationStatus, InvestigationPriority
from app.services.demo_data_service import demo_service
from sqlalchemy.ext.asyncio import AsyncSession

router = APIRouter()


class InvestigationCreate(BaseModel):
    title: str
    description: str
    alert_ids: Optional[List[str]] = None


class InvestigationResponse(BaseModel):
    id: str
    title: str
    description: str
    status: str
    priority: str
    created_at: datetime

    class Config:
        from_attributes = True


@router.get("/")
async def get_investigations(
    status: Optional[str] = None,
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Get list of investigations from database or demo data
    Mode is determined by user preference (is_demo_mode)
    """
    # Check if user is in demo mode
    is_demo_mode = current_user.get("is_demo_mode", True)

    # Return demo data if in demo mode
    if is_demo_mode:
        demo_investigations = demo_service.get_demo_investigations(limit=50)

        # Apply filter to demo data
        if status:
            demo_investigations = [i for i in demo_investigations if i["status"].lower() == status.lower()]

        return {
            "total": len(demo_investigations),
            "investigations": demo_investigations
        }

    # Real mode - fetch from database
    # Build query
    query = select(Investigation).order_by(desc(Investigation.created_at)).limit(50)

    # Apply filter
    if status:
        query = query.where(Investigation.status == status)

    # Execute query
    result = await db.execute(query)
    investigations_db = result.scalars().all()

    # Convert to response format
    investigations = [
        {
            "id": str(inv.id),
            "title": inv.title,
            "description": inv.description or "",
            "status": inv.status.value,
            "priority": inv.priority.value,
            "created_at": inv.created_at
        }
        for inv in investigations_db
    ]

    return {
        "total": len(investigations),
        "investigations": investigations
    }


@router.post("/", status_code=201)
async def create_investigation(
    investigation: InvestigationCreate,
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Create a new investigation
    """
    # Create new investigation
    new_investigation = Investigation(
        title=investigation.title,
        description=investigation.description,
        status=InvestigationStatus.OPEN,
        priority=InvestigationPriority.MEDIUM,
        alert_ids=investigation.alert_ids or []
    )

    db.add(new_investigation)
    await db.commit()
    await db.refresh(new_investigation)

    return {
        "id": str(new_investigation.id),
        "title": new_investigation.title,
        "description": new_investigation.description or "",
        "status": new_investigation.status.value,
        "priority": new_investigation.priority.value,
        "created_at": new_investigation.created_at
    }


@router.get("/{investigation_id}")
async def get_investigation(
    investigation_id: str,
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Get investigation details
    """
    # Get the investigation from database
    query = select(Investigation).where(Investigation.id == investigation_id)
    result = await db.execute(query)
    investigation = result.scalar_one_or_none()

    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")

    return {
        "id": str(investigation.id),
        "title": investigation.title,
        "description": investigation.description or "",
        "status": investigation.status.value,
        "priority": investigation.priority.value,
        "created_at": investigation.created_at,
        "updated_at": investigation.updated_at,
        "timeline": investigation.timeline or [],
        "findings": investigation.findings or "",
        "ai_summary": investigation.ai_summary or "",
        "ai_recommendations": investigation.ai_recommendations or [],
        "alert_ids": investigation.alert_ids or []
    }


class InvestigationUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None


@router.put("/{investigation_id}")
async def update_investigation(
    investigation_id: str,
    investigation_update: InvestigationUpdate,
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Update an investigation
    """
    # Get the investigation from database
    query = select(Investigation).where(Investigation.id == investigation_id)
    result = await db.execute(query)
    investigation = result.scalar_one_or_none()

    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")

    # Update fields if provided
    if investigation_update.title is not None:
        investigation.title = investigation_update.title
    if investigation_update.description is not None:
        investigation.description = investigation_update.description
    if investigation_update.status is not None:
        investigation.status = InvestigationStatus(investigation_update.status)
    if investigation_update.priority is not None:
        investigation.priority = InvestigationPriority(investigation_update.priority)

    # Save changes
    await db.commit()
    await db.refresh(investigation)

    return {
        "id": str(investigation.id),
        "title": investigation.title,
        "description": investigation.description or "",
        "status": investigation.status.value,
        "priority": investigation.priority.value,
        "created_at": investigation.created_at,
        "updated_at": investigation.updated_at
    }


@router.delete("/{investigation_id}")
async def delete_investigation(
    investigation_id: str,
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Delete an investigation
    """
    # Get the investigation from database
    query = select(Investigation).where(Investigation.id == investigation_id)
    result = await db.execute(query)
    investigation = result.scalar_one_or_none()

    if not investigation:
        raise HTTPException(status_code=404, detail="Investigation not found")

    # Delete the investigation
    await db.delete(investigation)
    await db.commit()

    return {"message": "Investigation deleted successfully"}


class ChatMessage(BaseModel):
    message: str


@router.post("/{investigation_id}/chat")
async def chat_with_investigation_assistant(
    investigation_id: str,
    chat_message: ChatMessage,
    current_user: dict = Depends(get_current_user_optional),
    db: AsyncSession = Depends(get_db)
):
    """
    Chat with AI assistant about the investigation
    Mode is determined by user preference (is_demo_mode)
    """
    from app.services.ollama_service import OllamaService
    from app.services.demo_data_service import demo_service

    ollama_service = OllamaService()

    # Get user's mode preference
    is_demo_mode = current_user.get("is_demo_mode", True)

    # Get investigation context based on mode
    if is_demo_mode:
        # Get investigation from demo data
        demo_investigations = demo_service.get_demo_investigations(limit=50)
        investigation = None
        for inv in demo_investigations:
            if inv.get("id") == investigation_id:
                investigation = inv
                break

        if not investigation:
            # Return a generic context if not found
            investigation = {
                "id": investigation_id,
                "title": "Demo Investigation",
                "description": "Sample investigation for demonstration",
                "status": "open",
                "priority": "medium",
                "alert_ids": [],
                "timeline": [],
                "techniques": [],
                "tactics": []
            }

        context = {
            "investigation_id": investigation_id,
            "title": investigation.get("title", "Demo Investigation"),
            "description": investigation.get("description", ""),
            "status": investigation.get("status", "open"),
            "priority": investigation.get("priority", "medium"),
            "related_alerts": investigation.get("alert_ids", []),
            "techniques": investigation.get("techniques", []),
            "tactics": investigation.get("tactics", []),
            "timeline": investigation.get("timeline", []),
            "mode": "demo"
        }
    else:
        # Real mode - Get from database
        query = select(Investigation).where(Investigation.id == investigation_id)
        result = await db.execute(query)
        investigation = result.scalar_one_or_none()

        if not investigation:
            raise HTTPException(status_code=404, detail="Investigation not found")

        # Get related alerts
        related_alert_ids = investigation.alert_ids or []
        related_alerts = []
        if related_alert_ids:
            from app.models.alert import Alert
            alerts_query = select(Alert).where(Alert.id.in_(related_alert_ids))
            alerts_result = await db.execute(alerts_query)
            alerts = alerts_result.scalars().all()
            related_alerts = [
                {
                    "id": str(alert.id),
                    "title": alert.title,
                    "severity": alert.severity.value,
                    "status": alert.status.value
                }
                for alert in alerts
            ]

        context = {
            "investigation_id": str(investigation.id),
            "title": investigation.title,
            "description": investigation.description or "",
            "status": investigation.status.value,
            "priority": investigation.priority.value,
            "related_alerts": related_alerts,
            "techniques": investigation.techniques or [],
            "tactics": investigation.tactics or [],
            "timeline": investigation.timeline or [],
            "findings": investigation.findings or "",
            "mode": "real"
        }

    response = await ollama_service.answer_security_query(
        chat_message.message,
        context=context
    )

    return {
        "message": chat_message.message,
        "response": response,
        "context": context,
        "timestamp": datetime.utcnow()
    }
