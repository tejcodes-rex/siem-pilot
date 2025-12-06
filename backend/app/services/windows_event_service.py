"""
Windows Event Log Service - Integrates with Winlogbeat data in Elasticsearch
Provides high-level querying and analysis of Windows security events
"""
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime, timedelta
from app.services.elasticsearch_service import ElasticsearchService
from app.core.config import settings

logger = logging.getLogger(__name__)


class WindowsEventService:
    """Service for analyzing Windows security events from Winlogbeat"""

    # Event ID mappings for better readability
    EVENT_DESCRIPTIONS = {
        "4624": "Successful Logon",
        "4625": "Failed Logon",
        "4634": "Logoff",
        "4648": "Explicit Credential Logon",
        "4672": "Special Privileges Assigned",
        "4688": "Process Creation",
        "4689": "Process Termination",
        "4720": "User Account Created",
        "4722": "User Account Enabled",
        "4723": "Password Change Attempted",
        "4724": "Password Reset Attempted",
        "4725": "User Account Disabled",
        "4726": "User Account Deleted",
        "4728": "Member Added to Security Group",
        "4732": "Member Added to Local Group",
        "4735": "Security Group Changed",
        "4738": "User Account Changed",
        "4740": "User Account Locked Out",
        "4756": "Member Added to Universal Security Group",
        "4776": "Credential Validation",
        "4104": "PowerShell Script Block",
        "4103": "PowerShell Module Logging",
        "7036": "Service State Change",
        "7040": "Service Start Type Changed",
        "7045": "New Service Installed"
    }

    # MITRE ATT&CK Technique Mappings
    MITRE_MAPPINGS = {
        "4625": ["T1110", "T1110.001", "T1110.003"],  # Brute Force
        "4720": ["T1136", "T1136.001"],  # Create Account
        "4726": ["T1531"],  # Account Access Removal
        "4104": ["T1059.001"],  # PowerShell
        "4688": ["T1059"],  # Command and Scripting Interpreter
        "4732": ["T1136.001", "T1078.003"],  # Valid Accounts
        "7045": ["T1543.003"],  # Create or Modify System Process
    }

    def __init__(self):
        """Initialize Windows Event Service"""
        self.es_service = ElasticsearchService()

    async def initialize(self):
        """Initialize Elasticsearch connection"""
        await self.es_service.initialize()
        logger.info("Windows Event Service initialized")

    async def search_winlogbeat_events(
        self,
        event_codes: Optional[List[str]] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        hostname: Optional[str] = None,
        username: Optional[str] = None,
        source_ip: Optional[str] = None,
        size: int = 100
    ) -> Dict[str, Any]:
        """
        Search Windows events from Winlogbeat indices

        Args:
            event_codes: List of Windows Event IDs to filter
            start_time: Start time for search
            end_time: End time for search
            hostname: Filter by hostname
            username: Filter by username
            source_ip: Filter by source IP
            size: Maximum number of results

        Returns:
            Dict containing search results
        """
        must_conditions = []

        # Event code filter
        if event_codes:
            must_conditions.append({"terms": {"event.code": event_codes}})

        # Hostname filter
        if hostname:
            must_conditions.append({"match": {"winlog.computer_name": hostname}})

        # Username filter
        if username:
            must_conditions.append({
                "bool": {
                    "should": [
                        {"match": {"winlog.event_data.TargetUserName": username}},
                        {"match": {"winlog.event_data.SubjectUserName": username}},
                        {"match": {"user.name": username}}
                    ]
                }
            })

        # Source IP filter
        if source_ip:
            must_conditions.append({"match": {"winlog.event_data.IpAddress": source_ip}})

        # Build query
        query = {"bool": {"must": must_conditions}} if must_conditions else {"match_all": {}}

        # Add time range
        if start_time or end_time:
            time_range = {}
            if start_time:
                time_range["gte"] = start_time.isoformat()
            if end_time:
                time_range["lte"] = end_time.isoformat()

            if "bool" not in query:
                query = {"bool": {"must": [query]}}

            query["bool"]["filter"] = [{"range": {"@timestamp": time_range}}]

        # Execute search
        search_body = {
            "query": query,
            "size": size,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": [
                "@timestamp",
                "event.code",
                "event.action",
                "winlog.event_data",
                "winlog.computer_name",
                "message",
                "host.name",
                "user.name"
            ]
        }

        response = await self.es_service.client.search(
            index="winlogbeat-*",
            body=search_body
        )

        hits = response["hits"]["hits"]
        events = []

        for hit in hits:
            source = hit["_source"]
            event_code = source.get("event", {}).get("code", "Unknown")

            events.append({
                "id": hit["_id"],
                "timestamp": source.get("@timestamp"),
                "event_code": event_code,
                "event_description": self.EVENT_DESCRIPTIONS.get(str(event_code), "Unknown Event"),
                "action": source.get("event", {}).get("action"),
                "computer_name": source.get("winlog", {}).get("computer_name"),
                "event_data": source.get("winlog", {}).get("event_data", {}),
                "message": source.get("message"),
                "mitre_techniques": self.MITRE_MAPPINGS.get(str(event_code), [])
            })

        return {
            "total": response["hits"]["total"]["value"],
            "events": events
        }

    async def detect_brute_force(
        self,
        threshold: int = 5,
        time_window_minutes: int = 5
    ) -> Dict[str, Any]:
        """
        Detect brute force attempts (multiple failed logins)

        Args:
            threshold: Number of failed attempts to trigger detection
            time_window_minutes: Time window for detection

        Returns:
            Dict containing detected brute force attempts
        """
        start_time = datetime.utcnow() - timedelta(minutes=time_window_minutes)

        query = {
            "bool": {
                "must": [
                    {"term": {"event.code": "4625"}}
                ],
                "filter": [
                    {"range": {"@timestamp": {"gte": start_time.isoformat()}}}
                ]
            }
        }

        search_body = {
            "query": query,
            "size": 0,
            "aggs": {
                "by_user": {
                    "terms": {
                        "field": "winlog.event_data.TargetUserName.keyword",
                        "size": 100
                    },
                    "aggs": {
                        "by_ip": {
                            "terms": {
                                "field": "winlog.event_data.IpAddress.keyword",
                                "size": 10
                            }
                        }
                    }
                }
            }
        }

        response = await self.es_service.client.search(
            index="winlogbeat-*",
            body=search_body
        )

        detections = []
        for user_bucket in response["aggregations"]["by_user"]["buckets"]:
            if user_bucket["doc_count"] >= threshold:
                ips = [ip["key"] for ip in user_bucket["by_ip"]["buckets"]]
                detections.append({
                    "username": user_bucket["key"],
                    "failed_attempts": user_bucket["doc_count"],
                    "source_ips": ips,
                    "threat_level": "HIGH" if user_bucket["doc_count"] >= 10 else "MEDIUM",
                    "mitre_techniques": ["T1110", "T1110.001"],  # Brute Force
                    "description": f"Brute force attack detected: {user_bucket['doc_count']} failed login attempts for user '{user_bucket['key']}'"
                })

        return {
            "detection_type": "Brute Force Attack",
            "time_window_minutes": time_window_minutes,
            "threshold": threshold,
            "detections": detections,
            "total_detections": len(detections)
        }

    async def detect_privilege_escalation(
        self,
        hours: int = 24
    ) -> Dict[str, Any]:
        """
        Detect potential privilege escalation (account creation, group changes)

        Args:
            hours: Look back period in hours

        Returns:
            Dict containing detected privilege escalation attempts
        """
        start_time = datetime.utcnow() - timedelta(hours=hours)

        # Event codes for privilege escalation
        priv_esc_events = ["4720", "4722", "4726", "4728", "4732", "4735", "4738", "4756"]

        events = await self.search_winlogbeat_events(
            event_codes=priv_esc_events,
            start_time=start_time,
            size=100
        )

        detections = []
        for event in events["events"]:
            detections.append({
                "timestamp": event["timestamp"],
                "event_code": event["event_code"],
                "description": event["event_description"],
                "target_user": event["event_data"].get("TargetUserName"),
                "subject_user": event["event_data"].get("SubjectUserName"),
                "computer": event["computer_name"],
                "threat_level": "HIGH" if event["event_code"] in ["4732", "4728", "4756"] else "MEDIUM",
                "mitre_techniques": event["mitre_techniques"]
            })

        return {
            "detection_type": "Privilege Escalation",
            "time_period_hours": hours,
            "detections": detections,
            "total_detections": len(detections)
        }

    async def detect_malicious_powershell(
        self,
        hours: int = 24
    ) -> Dict[str, Any]:
        """
        Detect malicious PowerShell activity

        Args:
            hours: Look back period in hours

        Returns:
            Dict containing detected malicious PowerShell activity
        """
        start_time = datetime.utcnow() - timedelta(hours=hours)

        query = {
            "bool": {
                "must": [
                    {"term": {"event.code": "4104"}}
                ],
                "should": [
                    {"wildcard": {"winlog.event_data.ScriptBlockText": "*EncodedCommand*"}},
                    {"wildcard": {"winlog.event_data.ScriptBlockText": "*Invoke-Expression*"}},
                    {"wildcard": {"winlog.event_data.ScriptBlockText": "*DownloadString*"}},
                    {"wildcard": {"winlog.event_data.ScriptBlockText": "*bypass*"}},
                    {"wildcard": {"winlog.event_data.ScriptBlockText": "*hidden*"}},
                    {"wildcard": {"winlog.event_data.ScriptBlockText": "*noprofile*"}}
                ],
                "minimum_should_match": 1,
                "filter": [
                    {"range": {"@timestamp": {"gte": start_time.isoformat()}}}
                ]
            }
        }

        search_body = {
            "query": query,
            "size": 50,
            "sort": [{"@timestamp": {"order": "desc"}}]
        }

        response = await self.es_service.client.search(
            index="winlogbeat-*",
            body=search_body
        )

        detections = []
        for hit in response["hits"]["hits"]:
            source = hit["_source"]
            script_text = source.get("winlog", {}).get("event_data", {}).get("ScriptBlockText", "")

            # Determine threat indicators
            indicators = []
            if "EncodedCommand" in script_text:
                indicators.append("Base64 Encoding")
            if "Invoke-Expression" in script_text or "IEX" in script_text:
                indicators.append("Dynamic Code Execution")
            if "DownloadString" in script_text:
                indicators.append("Download Cradle")
            if "bypass" in script_text.lower():
                indicators.append("Execution Policy Bypass")
            if "hidden" in script_text.lower():
                indicators.append("Hidden Window")

            detections.append({
                "timestamp": source.get("@timestamp"),
                "computer": source.get("winlog", {}).get("computer_name"),
                "script_preview": script_text[:200] + "..." if len(script_text) > 200 else script_text,
                "indicators": indicators,
                "threat_level": "HIGH" if len(indicators) >= 2 else "MEDIUM",
                "mitre_techniques": ["T1059.001"],  # PowerShell
                "description": f"Suspicious PowerShell detected with indicators: {', '.join(indicators)}"
            })

        return {
            "detection_type": "Malicious PowerShell",
            "time_period_hours": hours,
            "detections": detections,
            "total_detections": len(detections)
        }

    async def get_security_dashboard_stats(
        self,
        hours: int = 24
    ) -> Dict[str, Any]:
        """
        Get comprehensive security dashboard statistics

        Args:
            hours: Look back period in hours

        Returns:
            Dict containing dashboard statistics
        """
        start_time = datetime.utcnow() - timedelta(hours=hours)

        # Get event distribution
        query = {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": start_time.isoformat()}}}
                ]
            }
        }

        search_body = {
            "query": query,
            "size": 0,
            "aggs": {
                "event_codes": {
                    "terms": {
                        "field": "event.code",
                        "size": 20
                    }
                },
                "timeline": {
                    "date_histogram": {
                        "field": "@timestamp",
                        "fixed_interval": "1h"
                    }
                },
                "top_computers": {
                    "terms": {
                        "field": "winlog.computer_name.keyword",
                        "size": 10
                    }
                }
            }
        }

        response = await self.es_service.client.search(
            index="winlogbeat-*",
            body=search_body
        )

        # Process event codes
        event_distribution = []
        for bucket in response["aggregations"]["event_codes"]["buckets"]:
            event_code = str(bucket["key"])
            event_distribution.append({
                "event_code": event_code,
                "description": self.EVENT_DESCRIPTIONS.get(event_code, "Unknown"),
                "count": bucket["doc_count"]
            })

        # Get detections
        brute_force = await self.detect_brute_force(threshold=5, time_window_minutes=60)
        priv_esc = await self.detect_privilege_escalation(hours=hours)
        malicious_ps = await self.detect_malicious_powershell(hours=hours)

        return {
            "time_period_hours": hours,
            "total_events": response["hits"]["total"]["value"],
            "event_distribution": event_distribution,
            "timeline": [
                {"timestamp": bucket["key_as_string"], "count": bucket["doc_count"]}
                for bucket in response["aggregations"]["timeline"]["buckets"]
            ],
            "top_computers": [
                {"hostname": bucket["key"], "event_count": bucket["doc_count"]}
                for bucket in response["aggregations"]["top_computers"]["buckets"]
            ],
            "threat_detections": {
                "brute_force": brute_force,
                "privilege_escalation": priv_esc,
                "malicious_powershell": malicious_ps
            },
            "total_threats": (
                brute_force["total_detections"] +
                priv_esc["total_detections"] +
                malicious_ps["total_detections"]
            )
        }


# Global instance
windows_event_service = WindowsEventService()
