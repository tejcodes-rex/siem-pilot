"""
Natural Language Query endpoints
"""
from typing import List, Optional
from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from app.services.nl_query_service import NLQueryService
from app.core.security import get_current_user_optional

router = APIRouter()


class QueryRequest(BaseModel):
    query: str
    conversation_history: Optional[List[dict]] = None


class QueryResponse(BaseModel):
    query: str
    answer: str
    results_count: int
    summary: str


@router.post("/ask", response_model=QueryResponse)
async def ask_question(
    request: QueryRequest,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Ask a natural language question about security events
    Mode is determined by user preference (is_demo_mode)

    Examples:
    - "Show me all failed SSH login attempts in the last 24 hours"
    - "What are the top 10 source IPs with suspicious activity?"
    - "Analyze events from IP 192.168.1.100"
    """
    # Get user's mode preference
    is_demo_mode = current_user.get("is_demo_mode", True)

    # Initialize service with correct mode
    nl_service = NLQueryService(is_demo_mode=is_demo_mode)
    await nl_service.initialize()

    try:
        # Get AI answer with context
        answer = await nl_service.ask_question(
            request.query,
            conversation_history=request.conversation_history
        )

        # Get detailed results
        results = await nl_service.process_query(request.query)

        return {
            "query": request.query,
            "answer": answer,
            "results_count": results["results"]["total"],
            "summary": results["summary"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        await nl_service.close()


class SearchRequest(BaseModel):
    query: str
    limit: Optional[int] = 100


@router.post("/search")
async def search_logs(
    request: SearchRequest,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Search logs using natural language
    Mode is determined by user preference (is_demo_mode)
    """
    # Get user's mode preference
    is_demo_mode = current_user.get("is_demo_mode", True)

    # Initialize service with correct mode
    nl_service = NLQueryService(is_demo_mode=is_demo_mode)
    await nl_service.initialize()

    try:
        results = await nl_service.process_query(request.query)
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        await nl_service.close()
