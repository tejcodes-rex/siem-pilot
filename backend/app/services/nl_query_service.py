"""
Natural Language Query Service
Converts natural language questions to Elasticsearch queries
"""
import logging
import re
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from app.services.elasticsearch_service import ElasticsearchService
from app.services.ollama_service import OllamaService

logger = logging.getLogger(__name__)


class NLQueryService:
    """Service for processing natural language queries"""

    def __init__(self, is_demo_mode: bool = True):
        """Initialize NL query service

        Args:
            is_demo_mode: Whether to use demo data or real Elasticsearch data
        """
        self.is_demo_mode = is_demo_mode
        self.es_service = ElasticsearchService()
        self.ollama_service = OllamaService()

        # Pattern matching for common queries
        self.patterns = {
            "failed_login": r"(failed|unsuccessful)\s+(ssh|login|authentication)",
            "source_ip": r"(from|source|src)\s+(?:ip\s+)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})",
            "username": r"(user|username)\s+(\w+)",
            "time_range": r"(last|past|previous)\s+(\d+)\s+(hour|day|week|minute)s?",
            "top_n": r"top\s+(\d+)",
            "processes": r"(process|processes|programs?|executables?)",
            "process_action": r"(created|started|launched|running|executed)",
            "powershell": r"powershell|ps1|script",
            "chrome": r"chrome|browser",
            "docker": r"docker|container",
        }

    async def initialize(self):
        """Initialize the service"""
        await self.es_service.initialize()
        logger.info("NL Query service initialized")

    async def process_query(
        self,
        query: str,
        context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Process natural language query and return results

        Args:
            query: Natural language query
            context: Additional context

        Returns:
            Query results with explanation
        """
        # Extract query parameters
        params = await self._extract_parameters(query)

        # Check if in demo mode
        if self.is_demo_mode:
            # Return demo data
            results = await self._get_demo_results(params)
            summary = await self._generate_summary(query, results, params)

            return {
                "query": query,
                "parameters": params,
                "mode": "demo",
                "results": results,
                "summary": summary
            }

        # Real mode - Build Elasticsearch query
        es_query = await self._build_es_query(params)

        # Execute query
        results = await self.es_service.search_logs(
            query=es_query,
            start_time=params.get("start_time"),
            end_time=params.get("end_time"),
            size=params.get("limit", 100)
        )

        # Generate natural language summary
        summary = await self._generate_summary(query, results, params)

        return {
            "query": query,
            "parameters": params,
            "mode": "real",
            "es_query": es_query,
            "results": results,
            "summary": summary
        }

    async def _extract_parameters(self, query: str) -> Dict[str, Any]:
        """Extract parameters from natural language query"""
        params = {}
        logger.info(f"Extracting parameters from query: '{query}'")

        # Extract time range
        time_match = re.search(self.patterns["time_range"], query, re.IGNORECASE)
        if time_match:
            amount = int(time_match.group(2))
            unit = time_match.group(3).lower()

            if unit.startswith("hour"):
                delta = timedelta(hours=amount)
            elif unit.startswith("day"):
                delta = timedelta(days=amount)
            elif unit.startswith("week"):
                delta = timedelta(weeks=amount)
            elif unit.startswith("minute"):
                delta = timedelta(minutes=amount)
            else:
                delta = timedelta(hours=24)

            params["start_time"] = datetime.utcnow() - delta
            params["end_time"] = datetime.utcnow()

        # Detect "today" keyword
        if "today" in query.lower() and "start_time" not in params:
            params["start_time"] = datetime.utcnow() - timedelta(hours=24)
            params["end_time"] = datetime.utcnow()

        # Extract source IP
        ip_match = re.search(self.patterns["source_ip"], query, re.IGNORECASE)
        if ip_match:
            params["source_ip"] = ip_match.group(2)

        # Extract username
        user_match = re.search(self.patterns["username"], query, re.IGNORECASE)
        if user_match:
            params["username"] = user_match.group(2)

        # Extract top N
        top_match = re.search(self.patterns["top_n"], query, re.IGNORECASE)
        if top_match:
            params["limit"] = int(top_match.group(1))

        # Detect Windows event types
        has_process = re.search(self.patterns["processes"], query, re.IGNORECASE)
        has_powershell = re.search(self.patterns["powershell"], query, re.IGNORECASE)
        has_chrome = re.search(self.patterns["chrome"], query, re.IGNORECASE)
        has_docker = re.search(self.patterns["docker"], query, re.IGNORECASE)

        logger.info(f"Pattern matches - process:{has_process}, ps:{has_powershell}, chrome:{has_chrome}, docker:{has_docker}")

        if has_process or has_chrome or has_docker:
            params["event_type"] = "process_creation"
            params["winlog_event_id"] = "1"  # Sysmon Event ID 1
            if has_chrome:
                params["process_name"] = "chrome.exe"
            elif has_docker:
                params["process_name"] = "docker.exe"
            logger.info(f"Windows event params set: {params}")
        elif has_powershell:
            params["event_type"] = "powershell"
            params["winlog_event_id"] = "4104"  # PowerShell Script Block
        # Detect SIEM log event types
        elif re.search(r"(ssh|login|auth)", query, re.IGNORECASE):
            params["log_type"] = "auth"
        elif re.search(r"(firewall|network|connection)", query, re.IGNORECASE):
            params["log_type"] = "firewall"

        # Detect failed/success
        if re.search(r"(failed|unsuccessful|rejected)", query, re.IGNORECASE):
            params["action"] = "login_failed"
        elif re.search(r"(successful|accepted)", query, re.IGNORECASE):
            params["action"] = "login_success"

        return params

    async def _build_es_query(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Build Elasticsearch query from parameters"""
        must_clauses = []
        should_clauses = []

        # Windows event queries
        if "winlog_event_id" in params:
            must_clauses.append({"term": {"winlog.event_id": params["winlog_event_id"]}})

        if "process_name" in params:
            # Search in Windows event data
            should_clauses.append({"wildcard": {"winlog.event_data.Image": f"*{params['process_name']}*"}})
            should_clauses.append({"wildcard": {"winlog.event_data.ParentImage": f"*{params['process_name']}*"}})

        # SIEM log queries
        if "log_type" in params:
            must_clauses.append({"term": {"log_type.keyword": params["log_type"]}})

        # Action filter
        if "action" in params:
            must_clauses.append({"term": {"action.keyword": params["action"]}})

        # Source IP filter
        if "source_ip" in params:
            must_clauses.append({"term": {"source_ip": params["source_ip"]}})

        # Username filter
        if "username" in params:
            # Search both SIEM logs and Windows events
            should_clauses.append({"term": {"username": params["username"]}})
            should_clauses.append({"wildcard": {"winlog.event_data.User": f"*{params['username']}*"}})

        # Build final query
        if must_clauses or should_clauses:
            query = {"bool": {}}
            if must_clauses:
                query["bool"]["must"] = must_clauses
            if should_clauses:
                query["bool"]["should"] = should_clauses
                if not must_clauses:
                    query["bool"]["minimum_should_match"] = 1
            return query
        else:
            return {"match_all": {}}

    async def _get_demo_results(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Get demo results based on query parameters"""
        from app.services.demo_data_service import demo_service

        # Get demo logs
        demo_logs = demo_service.get_demo_logs(limit=params.get("limit", 100))

        # Apply filters based on params
        filtered_logs = demo_logs

        # Filter by source IP
        if "source_ip" in params:
            filtered_logs = [
                log for log in filtered_logs
                if log.get("source_ip") == params["source_ip"]
            ]

        # Filter by username
        if "username" in params:
            filtered_logs = [
                log for log in filtered_logs
                if params["username"].lower() in log.get("user", "").lower()
            ]

        # Filter by log type
        if "log_type" in params:
            filtered_logs = [
                log for log in filtered_logs
                if log.get("log_type") == params["log_type"]
            ]

        # Filter by action
        if "action" in params:
            # Map action to severity or message content
            if "failed" in params["action"]:
                filtered_logs = [
                    log for log in filtered_logs
                    if "failed" in log.get("message", "").lower()
                    or log.get("severity") in ["error", "critical"]
                ]
            elif "success" in params["action"]:
                filtered_logs = [
                    log for log in filtered_logs
                    if log.get("severity") == "info"
                ]

        # Filter by process name (for Windows events)
        if "process_name" in params:
            filtered_logs = [
                log for log in filtered_logs
                if params["process_name"].lower() in str(log.get("details", {})).lower()
            ]

        return {
            "total": len(filtered_logs),
            "hits": filtered_logs
        }

    async def _generate_summary(
        self,
        query: str,
        results: Dict[str, Any],
        params: Dict[str, Any]
    ) -> str:
        """Generate natural language summary of results"""
        total = results.get("total", 0)

        # Simple template-based summary
        if total == 0:
            return f"No results found for your query: '{query}'"

        summary_parts = [f"Found {total} matching events"]

        if "start_time" in params and "end_time" in params:
            duration = params["end_time"] - params["start_time"]
            if duration.days > 0:
                summary_parts.append(f"in the last {duration.days} day(s)")
            else:
                hours = duration.seconds // 3600
                summary_parts.append(f"in the last {hours} hour(s)")

        if "log_type" in params:
            summary_parts.append(f"of type '{params['log_type']}'")

        if "source_ip" in params:
            summary_parts.append(f"from IP {params['source_ip']}")

        if "action" in params:
            summary_parts.append(f"with action '{params['action']}'")

        return " ".join(summary_parts) + "."

    async def ask_question(
        self,
        question: str,
        conversation_history: Optional[List[Dict[str, str]]] = None
    ) -> str:
        """
        Ask a question and get a response with context

        Args:
            question: User's question
            conversation_history: Previous conversation

        Returns:
            Generated response
        """
        # Process the query to get context
        query_results = await self.process_query(question)

        # Use LLM to generate answer with context
        context = {
            "results_count": query_results["results"]["total"],
            "results_summary": query_results["summary"],
            "sample_events": query_results["results"]["hits"][:5]  # First 5 events
        }

        answer = await self.ollama_service.answer_security_query(
            question,
            context=context,
            conversation_history=conversation_history
        )

        return answer

    async def close(self):
        """Close the service"""
        await self.es_service.close()
