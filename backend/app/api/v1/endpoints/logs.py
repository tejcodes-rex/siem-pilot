"""
Logs endpoints
"""
from typing import Optional
from fastapi import APIRouter, HTTPException, Depends, UploadFile, File, Query
from pydantic import BaseModel
from datetime import datetime, timedelta
from app.services.log_ingestion_service import LogIngestionService
from app.services.elasticsearch_service import ElasticsearchService
from app.core.security import get_current_user_optional

router = APIRouter()


class LogIngestRequest(BaseModel):
    logs: list[str]
    source: str = "api"


@router.post("/ingest")
async def ingest_logs(
    request: LogIngestRequest,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Ingest log entries
    """
    ingestion_service = LogIngestionService()
    await ingestion_service.initialize()

    try:
        result = await ingestion_service.ingest_log_batch(
            request.logs,
            source=request.source
        )

        return {
            "status": "success",
            "ingested": result["success"],
            "failed": result["failed"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        await ingestion_service.close()


@router.post("/upload")
async def upload_log_file(
    file: UploadFile = File(...),
    source: str = Query("upload"),
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Upload a log file for ingestion
    """
    if not file.filename.endswith(('.log', '.txt')):
        raise HTTPException(status_code=400, detail="Only .log and .txt files are supported")

    try:
        # Read file content
        content = await file.read()
        log_lines = content.decode('utf-8', errors='ignore').splitlines()

        # Ingest logs
        ingestion_service = LogIngestionService()
        await ingestion_service.initialize()

        result = await ingestion_service.ingest_log_batch(
            log_lines,
            source=source
        )

        await ingestion_service.close()

        return {
            "filename": file.filename,
            "status": "success",
            "ingested": result["success"],
            "failed": result["failed"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/search")
async def search_logs(
    query: Optional[str] = Query(None, description="Search query"),
    start_time: Optional[datetime] = Query(None, description="Start time"),
    end_time: Optional[datetime] = Query(None, description="End time"),
    source: Optional[str] = Query(None, description="Log source"),
    severity: Optional[str] = Query(None, description="Severity level"),
    limit: int = Query(100, description="Max results"),
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Search logs with filters
    Mode is determined by user preference (is_demo_mode)
    """
    # Check if user is in demo mode
    is_demo_mode = current_user.get("is_demo_mode", True)

    if is_demo_mode:
        # Return demo logs
        from app.services.demo_data_service import demo_service
        demo_logs = demo_service.get_demo_logs(limit=limit)

        # Apply filters to demo data
        if source:
            demo_logs = [log for log in demo_logs if log.get("source", "").lower() == source.lower()]
        if severity:
            demo_logs = [log for log in demo_logs if log.get("severity", "").lower() == severity.lower()]
        if query:
            # Simple keyword search in message
            query_lower = query.lower()
            demo_logs = [log for log in demo_logs if query_lower in log.get("message", "").lower()]

        return {
            "total": len(demo_logs),
            "logs": demo_logs
        }

    # Real mode - search Elasticsearch
    es_service = ElasticsearchService()
    await es_service.initialize()

    try:
        # Build query
        must_clauses = []

        if query:
            must_clauses.append({"query_string": {"query": query}})

        if source:
            must_clauses.append({"term": {"source": source}})

        if severity:
            must_clauses.append({"term": {"severity": severity}})

        es_query = {"bool": {"must": must_clauses}} if must_clauses else {"match_all": {}}

        # Search
        results = await es_service.search_logs(
            query=es_query,
            start_time=start_time,
            end_time=end_time,
            size=limit
        )

        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        await es_service.close()


@router.get("/stats")
async def get_log_statistics(
    hours: int = Query(24, description="Hours to look back"),
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Get log statistics
    Mode is determined by user preference (is_demo_mode)
    """
    # Check if user is in demo mode
    is_demo_mode = current_user.get("is_demo_mode", True)

    if is_demo_mode:
        # Return demo stats
        from app.services.demo_data_service import demo_service
        return demo_service.get_demo_dashboard_stats()

    # Real mode - query Elasticsearch
    es_service = ElasticsearchService()
    await es_service.initialize()

    try:
        start_time = datetime.utcnow() - timedelta(hours=hours)

        # Get total logs
        total_result = await es_service.search_logs(
            start_time=start_time,
            size=0
        )

        # Get top sources
        sources = await es_service.aggregate_logs(
            field="source.keyword",
            start_time=start_time,
            size=10
        )

        # Get severity distribution
        severity = await es_service.aggregate_logs(
            field="severity.keyword",
            start_time=start_time,
            size=10
        )

        return {
            "period": f"Last {hours} hours",
            "total_logs": total_result["total"],
            "top_sources": sources["buckets"],
            "severity_distribution": severity["buckets"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        await es_service.close()
