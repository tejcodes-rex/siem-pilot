"""
API endpoints for Windows Security Events from Winlogbeat
"""
import logging
from datetime import datetime, timedelta
from typing import Optional, List
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services.windows_event_service import windows_event_service
from app.services.ollama_service import ollama_service

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/windows-events", tags=["Windows Events"])


class EventSearchRequest(BaseModel):
    """Request model for event search"""
    event_codes: Optional[List[str]] = Field(None, description="List of Windows Event IDs")
    start_time: Optional[datetime] = Field(None, description="Start time for search")
    end_time: Optional[datetime] = Field(None, description="End time for search")
    hostname: Optional[str] = Field(None, description="Filter by hostname")
    username: Optional[str] = Field(None, description="Filter by username")
    source_ip: Optional[str] = Field(None, description="Filter by source IP")
    size: int = Field(100, ge=1, le=1000, description="Maximum results")


class NaturalLanguageQueryRequest(BaseModel):
    """Request model for natural language queries"""
    query: str = Field(..., description="Natural language question about security events")
    time_range_hours: int = Field(24, ge=1, le=168, description="Time range in hours (default 24)")


@router.post("/search")
async def search_events(request: EventSearchRequest):
    """
    Search Windows security events with filters

    Example:
    ```
    {
        "event_codes": ["4625", "4720"],
        "start_time": "2025-11-08T00:00:00Z",
        "size": 50
    }
    ```
    """
    try:
        results = await windows_event_service.search_winlogbeat_events(
            event_codes=request.event_codes,
            start_time=request.start_time,
            end_time=request.end_time,
            hostname=request.hostname,
            username=request.username,
            source_ip=request.source_ip,
            size=request.size
        )
        return results
    except Exception as e:
        logger.error(f"Error searching events: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/dashboard")
async def get_dashboard_stats(
    hours: int = Query(24, ge=1, le=168, description="Time period in hours")
):
    """
    Get comprehensive security dashboard statistics

    Returns:
    - Total events count
    - Event distribution by type
    - Timeline of events
    - Top computers
    - Threat detections (brute force, privilege escalation, malicious PowerShell)
    """
    try:
        stats = await windows_event_service.get_security_dashboard_stats(hours=hours)
        return stats
    except Exception as e:
        logger.error(f"Error getting dashboard stats: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/detections/brute-force")
async def detect_brute_force(
    threshold: int = Query(5, ge=1, le=100, description="Failed login threshold"),
    time_window_minutes: int = Query(5, ge=1, le=60, description="Time window in minutes")
):
    """
    Detect brute force attacks (multiple failed login attempts)

    Returns detected brute force attempts with:
    - Username being targeted
    - Number of failed attempts
    - Source IPs
    - Threat level
    - MITRE ATT&CK techniques
    """
    try:
        detections = await windows_event_service.detect_brute_force(
            threshold=threshold,
            time_window_minutes=time_window_minutes
        )
        return detections
    except Exception as e:
        logger.error(f"Error detecting brute force: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/detections/privilege-escalation")
async def detect_privilege_escalation(
    hours: int = Query(24, ge=1, le=168, description="Look back period in hours")
):
    """
    Detect privilege escalation attempts

    Monitors:
    - User account creation/deletion
    - Group membership changes
    - Account privilege modifications

    Returns detections with MITRE ATT&CK mappings
    """
    try:
        detections = await windows_event_service.detect_privilege_escalation(hours=hours)
        return detections
    except Exception as e:
        logger.error(f"Error detecting privilege escalation: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/detections/malicious-powershell")
async def detect_malicious_powershell(
    hours: int = Query(24, ge=1, le=168, description="Look back period in hours")
):
    """
    Detect malicious PowerShell activity

    Detects:
    - Base64 encoded commands
    - Download cradles
    - Execution policy bypasses
    - Hidden windows
    - Dynamic code execution (Invoke-Expression)

    Returns detections with threat indicators and MITRE ATT&CK techniques
    """
    try:
        detections = await windows_event_service.detect_malicious_powershell(hours=hours)
        return detections
    except Exception as e:
        logger.error(f"Error detecting malicious PowerShell: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/query/natural-language")
async def natural_language_query(request: NaturalLanguageQueryRequest):
    """
    Query security events using natural language

    Examples:
    - "Show me all failed login attempts in the last hour"
    - "What users were created today?"
    - "Find suspicious PowerShell activity"
    - "Who has been trying to brute force?"
    - "Show privilege escalation attempts"

    The AI will analyze the question, query the appropriate events,
    and return both the results and a natural language explanation.
    """
    try:
        # Parse the natural language query to determine intent
        start_time = datetime.utcnow() - timedelta(hours=request.time_range_hours)

        # Use Groq LLM to understand the query and extract parameters
        analysis_prompt = f"""
You are a security analyst assistant. Analyze this user query about Windows security events:

User Query: "{request.query}"

Available Event Types:
- 4625: Failed Logon (brute force attacks)
- 4624: Successful Logon
- 4720: User Account Created
- 4726: User Account Deleted
- 4104: PowerShell Script Block
- 4688: Process Creation
- 4732: Member Added to Security Group
- 7045: New Service Installed

Extract:
1. Event codes relevant to the query (comma-separated)
2. Time sensitivity (recent, today, last hour, etc.)
3. Specific entities mentioned (usernames, IPs, hostnames)
4. Detection type (brute_force, privilege_escalation, malicious_powershell, or general)

Return ONLY a JSON object with keys: event_codes, detection_type, entities
"""

        llm_response = await ollama_service.query(analysis_prompt)

        # Extract parameters from LLM response
        # For now, use keyword matching as fallback
        query_lower = request.query.lower()

        event_codes = None
        detection_type = "general"

        if any(keyword in query_lower for keyword in ["failed", "brute", "login fail", "authentication fail"]):
            event_codes = ["4625"]
            detection_type = "brute_force"
        elif any(keyword in query_lower for keyword in ["user creat", "account creat", "new user", "privilege"]):
            event_codes = ["4720", "4726", "4732"]
            detection_type = "privilege_escalation"
        elif any(keyword in query_lower for keyword in ["powershell", "script", "ps1", "encoded"]):
            event_codes = ["4104"]
            detection_type = "malicious_powershell"
        elif any(keyword in query_lower for keyword in ["process", "execution", "command"]):
            event_codes = ["4688"]
        elif any(keyword in query_lower for keyword in ["service", "installed"]):
            event_codes = ["7045", "7036"]

        # Execute the appropriate query
        if detection_type == "brute_force":
            results = await windows_event_service.detect_brute_force(
                threshold=3,
                time_window_minutes=request.time_range_hours * 60
            )
        elif detection_type == "privilege_escalation":
            results = await windows_event_service.detect_privilege_escalation(
                hours=request.time_range_hours
            )
        elif detection_type == "malicious_powershell":
            results = await windows_event_service.detect_malicious_powershell(
                hours=request.time_range_hours
            )
        else:
            results = await windows_event_service.search_winlogbeat_events(
                event_codes=event_codes,
                start_time=start_time,
                size=100
            )

        # Generate natural language explanation
        explanation_prompt = f"""
User asked: "{request.query}"

Security Event Results:
{results}

Provide a concise, actionable summary (2-3 sentences) explaining:
1. What was found
2. Any security concerns
3. Recommended actions if needed

Be specific and reference actual numbers and details from the results.
"""

        explanation = await ollama_service.query(explanation_prompt)

        return {
            "query": request.query,
            "detection_type": detection_type,
            "event_codes_searched": event_codes,
            "time_range_hours": request.time_range_hours,
            "results": results,
            "ai_explanation": explanation,
            "timestamp": datetime.utcnow().isoformat()
        }

    except Exception as e:
        logger.error(f"Error processing natural language query: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/event-types")
async def get_event_types():
    """
    Get list of monitored Windows Event IDs with descriptions and MITRE ATT&CK mappings
    """
    from app.services.windows_event_service import WindowsEventService

    event_types = []
    for event_id, description in WindowsEventService.EVENT_DESCRIPTIONS.items():
        event_types.append({
            "event_id": event_id,
            "description": description,
            "mitre_techniques": WindowsEventService.MITRE_MAPPINGS.get(event_id, []),
            "category": _get_event_category(event_id)
        })

    return {"event_types": event_types, "total": len(event_types)}


def _get_event_category(event_id: str) -> str:
    """Categorize event ID"""
    if event_id in ["4624", "4625", "4634", "4648", "4776"]:
        return "Authentication"
    elif event_id in ["4720", "4722", "4723", "4724", "4725", "4726"]:
        return "Account Management"
    elif event_id in ["4728", "4732", "4735", "4756"]:
        return "Group Management"
    elif event_id in ["4688", "4689"]:
        return "Process Tracking"
    elif event_id in ["4104", "4103"]:
        return "PowerShell"
    elif event_id in ["7036", "7040", "7045"]:
        return "Service Control"
    else:
        return "Other"
