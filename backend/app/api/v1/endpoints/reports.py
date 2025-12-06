"""
Reports endpoints
"""
from typing import Optional
from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel
from datetime import datetime, timedelta
from app.services.report_service import ReportService
from app.core.security import get_current_user_optional

router = APIRouter()


class ReportRequest(BaseModel):
    title: str
    report_type: str
    start_date: datetime
    end_date: datetime
    alert_ids: Optional[list] = None
    investigation_ids: Optional[list] = None


class ReportResponse(BaseModel):
    id: str
    title: str
    report_type: str
    format: str
    created_at: datetime
    file_path: Optional[str] = None


@router.get("/")
async def get_reports(
    report_type: Optional[str] = None,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Get list of generated reports
    """
    sample_reports = [
        {
            "id": "report-001",
            "title": "Weekly Security Summary",
            "report_type": "threat_summary",
            "format": "pdf",
            "created_at": datetime.utcnow(),
            "file_path": "/reports/weekly-summary.pdf"
        }
    ]

    return {
        "total": len(sample_reports),
        "reports": sample_reports
    }


@router.post("/generate", status_code=202)
async def generate_report(
    report_request: ReportRequest,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Generate a new security report

    Report types:
    - threat_summary: Summary of threats detected
    - investigation_report: Detailed investigation report
    - alert_summary: Summary of alerts
    - executive_summary: High-level executive summary
    """
    report_service = ReportService()

    try:
        report = await report_service.generate_report(
            title=report_request.title,
            report_type=report_request.report_type,
            start_date=report_request.start_date,
            end_date=report_request.end_date,
            alert_ids=report_request.alert_ids,
            investigation_ids=report_request.investigation_ids,
            generated_by=current_user.get("sub")
        )

        return {
            "id": report["id"],
            "status": "generating",
            "message": "Report generation started",
            "estimated_time": "2-5 minutes"
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{report_id}")
async def get_report(
    report_id: str,
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Get report details
    """
    return {
        "id": report_id,
        "title": "Security Report",
        "report_type": "threat_summary",
        "format": "pdf",
        "created_at": datetime.utcnow(),
        "executive_summary": "This report summarizes security threats detected in the last week.",
        "file_path": f"/reports/{report_id}.pdf"
    }


@router.post("/quick-summary")
async def generate_quick_summary(
    hours: int = Query(24, description="Hours to look back"),
    current_user: dict = Depends(get_current_user_optional)
):
    """
    Generate a quick AI summary of recent security events
    Mode is determined by user preference (is_demo_mode)
    """
    from app.services.ollama_service import OllamaService
    from app.services.elasticsearch_service import ElasticsearchService
    from app.services.demo_data_service import demo_service

    # Get user's mode preference
    is_demo_mode = current_user.get("is_demo_mode", True)

    ollama_service = OllamaService()

    try:
        if is_demo_mode:
            # Get demo data
            demo_alerts = demo_service.get_demo_alerts(limit=50)
            demo_logs = demo_service.get_demo_logs(limit=100)

            # Generate AI summary from demo data
            summary = await ollama_service.generate_report_summary(
                findings=[{
                    "total_alerts": len(demo_alerts),
                    "total_events": len(demo_logs),
                    "recent_alerts": demo_alerts[:10],
                    "recent_events": demo_logs[:10],
                    "mode": "demo"
                }],
                report_type="executive"
            )

            return {
                "period": f"Last {hours} hours (Demo Data)",
                "total_events": len(demo_logs),
                "total_alerts": len(demo_alerts),
                "summary": summary,
                "mode": "demo",
                "generated_at": datetime.utcnow()
            }
        else:
            # Real mode - query Elasticsearch
            es_service = ElasticsearchService()
            await es_service.initialize()

            # Get recent events
            start_time = datetime.utcnow() - timedelta(hours=hours)
            logs = await es_service.search_logs(
                start_time=start_time,
                size=100
            )

            # Generate AI summary
            summary = await ollama_service.generate_report_summary(
                findings=[{
                    "total_events": logs["total"],
                    "recent_events": logs["hits"][:10],
                    "mode": "real"
                }],
                report_type="executive"
            )

            await es_service.close()

            return {
                "period": f"Last {hours} hours",
                "total_events": logs["total"],
                "summary": summary,
                "mode": "real",
                "generated_at": datetime.utcnow()
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
