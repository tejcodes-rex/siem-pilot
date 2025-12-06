"""
Report generation service
"""
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime
from pathlib import Path
import json
from app.services.ollama_service import OllamaService
from app.services.elasticsearch_service import ElasticsearchService
from app.core.config import settings

logger = logging.getLogger(__name__)


class ReportService:
    """Service for generating security reports"""

    def __init__(self):
        """Initialize report service"""
        self.ollama_service = OllamaService()
        self.es_service = ElasticsearchService()
        self.output_path = Path(settings.REPORT_OUTPUT_PATH)
        self.output_path.mkdir(parents=True, exist_ok=True)

    async def generate_report(
        self,
        title: str,
        report_type: str,
        start_date: datetime,
        end_date: datetime,
        alert_ids: Optional[List[str]] = None,
        investigation_ids: Optional[List[str]] = None,
        generated_by: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Generate a comprehensive security report

        Args:
            title: Report title
            report_type: Type of report
            start_date: Start date for report data
            end_date: End date for report data
            alert_ids: Optional list of alert IDs to include
            investigation_ids: Optional list of investigation IDs
            generated_by: User who generated the report

        Returns:
            Report metadata
        """
        await self.es_service.initialize()

        # Gather data
        findings = await self._gather_findings(start_date, end_date, alert_ids)

        # Generate executive summary with LLM
        executive_summary = await self.ollama_service.generate_report_summary(
            findings=findings,
            report_type=report_type
        )

        # Generate report content
        report_content = await self._generate_report_content(
            title=title,
            report_type=report_type,
            start_date=start_date,
            end_date=end_date,
            findings=findings,
            executive_summary=executive_summary
        )

        # Save report
        report_id = f"report-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"
        file_path = self.output_path / f"{report_id}.json"

        with open(file_path, 'w') as f:
            json.dump(report_content, f, indent=2, default=str)

        logger.info(f"Generated report {report_id}")

        await self.es_service.close()

        return {
            "id": report_id,
            "title": title,
            "type": report_type,
            "file_path": str(file_path),
            **report_content
        }

    async def _gather_findings(
        self,
        start_date: datetime,
        end_date: datetime,
        alert_ids: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """Gather security findings for the report"""
        findings = []

        # Get all logs in the time range
        logs = await self.es_service.search_logs(
            start_time=start_date,
            end_time=end_date,
            size=1000
        )

        # Aggregate by severity
        severity_agg = await self.es_service.aggregate_logs(
            field="severity.keyword",
            start_time=start_date,
            end_time=end_date
        )

        # Aggregate by source
        source_agg = await self.es_service.aggregate_logs(
            field="source.keyword",
            start_time=start_date,
            end_time=end_date
        )

        findings.append({
            "type": "overview",
            "total_events": logs["total"],
            "severity_distribution": severity_agg["buckets"],
            "top_sources": source_agg["buckets"]
        })

        # Look for authentication failures
        auth_query = {
            "bool": {
                "must": [
                    {"match": {"event_type": "authentication"}},
                    {"match": {"parsed.action": "Failed"}}
                ]
            }
        }

        auth_failures = await self.es_service.search_logs(
            query=auth_query,
            start_time=start_date,
            end_time=end_date,
            size=100
        )

        if auth_failures["total"] > 0:
            findings.append({
                "type": "authentication_failures",
                "count": auth_failures["total"],
                "severity": "medium" if auth_failures["total"] < 10 else "high",
                "events": auth_failures["hits"][:10]
            })

        return findings

    async def _generate_report_content(
        self,
        title: str,
        report_type: str,
        start_date: datetime,
        end_date: datetime,
        findings: List[Dict[str, Any]],
        executive_summary: str
    ) -> Dict[str, Any]:
        """Generate structured report content"""
        content = {
            "title": title,
            "type": report_type,
            "generated_at": datetime.utcnow().isoformat(),
            "period": {
                "start": start_date.isoformat(),
                "end": end_date.isoformat()
            },
            "executive_summary": executive_summary,
            "findings": findings,
            "recommendations": await self._generate_recommendations(findings),
            "metrics": self._calculate_metrics(findings)
        }

        return content

    async def _generate_recommendations(
        self,
        findings: List[Dict[str, Any]]
    ) -> List[str]:
        """Generate security recommendations based on findings"""
        recommendations = []

        for finding in findings:
            if finding.get("type") == "authentication_failures":
                if finding.get("count", 0) > 10:
                    recommendations.append(
                        "Implement rate limiting on authentication endpoints to prevent brute force attacks"
                    )
                    recommendations.append(
                        "Consider enabling multi-factor authentication for all users"
                    )

        # Add general recommendations
        recommendations.append("Regularly update and patch all systems")
        recommendations.append("Conduct periodic security awareness training")

        return recommendations

    def _calculate_metrics(
        self,
        findings: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Calculate report metrics"""
        metrics = {
            "total_findings": len(findings),
            "high_severity_count": 0,
            "medium_severity_count": 0,
            "low_severity_count": 0
        }

        for finding in findings:
            severity = finding.get("severity", "low")
            if severity == "high" or severity == "critical":
                metrics["high_severity_count"] += 1
            elif severity == "medium":
                metrics["medium_severity_count"] += 1
            else:
                metrics["low_severity_count"] += 1

        return metrics
