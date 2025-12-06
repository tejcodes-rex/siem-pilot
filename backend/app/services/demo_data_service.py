"""
Demo Data Service - Provides realistic sample data for demo mode
"""
from datetime import datetime, timedelta
from typing import List, Dict
import random
import uuid


class DemoDataService:
    """Service to generate realistic demo data for SIEM demonstration"""

    def __init__(self):
        self.demo_techniques = [
            {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"},
            {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
            {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
            {"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact"},
            {"id": "T1055", "name": "Process Injection", "tactic": "Privilege Escalation"},
            {"id": "T1003", "name": "OS Credential Dumping", "tactic": "Credential Access"},
            {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"},
            {"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
        ]

        self.demo_source_ips = [
            "192.168.1.100", "10.0.0.25", "172.16.0.50",
            "203.0.113.5", "198.51.100.42", "192.0.2.15"
        ]

        self.demo_hostnames = [
            "WORKSTATION-01", "SERVER-DC01", "WEB-SERVER-02",
            "DB-SERVER-01", "MAIL-SERVER", "FILE-SERVER-03"
        ]

        self.demo_users = [
            "admin", "john.doe", "jane.smith", "bob.wilson",
            "alice.johnson", "charlie.brown", "system"
        ]

    def get_demo_alerts(self, limit: int = 20) -> List[Dict]:
        """Generate demo security alerts"""
        alerts = []
        now = datetime.utcnow()

        alert_templates = [
            {
                "title": "Multiple Failed Login Attempts Detected",
                "description": "Brute force attack detected from {ip} targeting user {user}",
                "severity": "high",
                "status": "open",
                "rule_name": "Brute Force Detection"
            },
            {
                "title": "Suspicious PowerShell Execution",
                "description": "Obfuscated PowerShell command detected on {host}",
                "severity": "critical",
                "status": "investigating",
                "rule_name": "PowerShell Obfuscation"
            },
            {
                "title": "Unusual Outbound Network Traffic",
                "description": "High volume of outbound connections from {host} to {ip}",
                "severity": "medium",
                "status": "open",
                "rule_name": "Data Exfiltration Detection"
            },
            {
                "title": "Privilege Escalation Attempt",
                "description": "User {user} attempted to elevate privileges on {host}",
                "severity": "high",
                "status": "open",
                "rule_name": "Privilege Escalation"
            },
            {
                "title": "Malware Detected",
                "description": "Suspicious file execution detected on {host}",
                "severity": "critical",
                "status": "investigating",
                "rule_name": "Malware Detection"
            },
            {
                "title": "Unauthorized Access Attempt",
                "description": "Failed authentication from unusual location for user {user}",
                "severity": "medium",
                "status": "resolved",
                "rule_name": "Geo-Location Anomaly"
            },
            {
                "title": "Registry Modification Detected",
                "description": "Suspicious registry changes on {host} by {user}",
                "severity": "medium",
                "status": "open",
                "rule_name": "Registry Tampering"
            },
            {
                "title": "Lateral Movement Detected",
                "description": "Suspicious SMB activity from {host} to multiple targets",
                "severity": "high",
                "status": "investigating",
                "rule_name": "Lateral Movement"
            },
        ]

        for i in range(min(limit, 50)):
            template = random.choice(alert_templates)
            technique = random.choice(self.demo_techniques)

            alert = {
                "id": str(uuid.uuid4()),
                "title": template["title"],
                "description": template["description"].format(
                    ip=random.choice(self.demo_source_ips),
                    host=random.choice(self.demo_hostnames),
                    user=random.choice(self.demo_users)
                ),
                "severity": template["severity"],
                "status": template["status"],
                "source_ip": random.choice(self.demo_source_ips),
                "destination_ip": random.choice(self.demo_source_ips),
                "hostname": random.choice(self.demo_hostnames),
                "username": random.choice(self.demo_users),
                "rule_name": template["rule_name"],
                "threat_score": random.randint(50, 95),
                "technique_id": technique["id"],
                "technique_name": technique["name"],
                "tactic": technique["tactic"],
                "event_count": random.randint(1, 100),
                "first_seen": (now - timedelta(hours=random.randint(1, 72))).isoformat(),
                "last_seen": (now - timedelta(minutes=random.randint(5, 180))).isoformat(),
                "created_at": (now - timedelta(hours=random.randint(1, 48))).isoformat(),
                "updated_at": (now - timedelta(minutes=random.randint(1, 30))).isoformat(),
                "mitre_technique_id": technique["id"],
                "raw_logs": []
            }
            alerts.append(alert)

        # Sort by created_at descending
        alerts.sort(key=lambda x: x["created_at"], reverse=True)
        return alerts

    def get_demo_investigations(self, limit: int = 20) -> List[Dict]:
        """Generate demo security investigations"""
        investigations = []
        now = datetime.utcnow()

        investigation_templates = [
            {
                "title": "Ransomware Incident Investigation",
                "description": "Investigating potential ransomware activity on multiple endpoints",
                "priority": "critical",
                "status": "in_progress"
            },
            {
                "title": "Insider Threat Analysis",
                "description": "Unusual data access patterns detected for privileged user",
                "priority": "high",
                "status": "open"
            },
            {
                "title": "Phishing Campaign Investigation",
                "description": "Multiple users reported suspicious emails, investigating email infrastructure",
                "priority": "high",
                "status": "in_progress"
            },
            {
                "title": "Unauthorized Access Investigation",
                "description": "After-hours access to sensitive systems detected",
                "priority": "medium",
                "status": "open"
            },
            {
                "title": "Data Exfiltration Analysis",
                "description": "Large data transfer to unknown external IP detected",
                "priority": "high",
                "status": "in_progress"
            },
            {
                "title": "Malware Outbreak Response",
                "description": "Coordinated response to malware detection across 15 endpoints",
                "priority": "critical",
                "status": "resolved"
            },
        ]

        for i in range(min(limit, 30)):
            template = random.choice(investigation_templates)
            techniques = random.sample(self.demo_techniques, random.randint(1, 3))

            investigation = {
                "id": str(uuid.uuid4()),
                "title": template["title"],
                "description": template["description"],
                "status": template["status"],
                "priority": template["priority"],
                "created_by": random.choice(self.demo_users),
                "assigned_to": random.choice(self.demo_users),
                "alert_ids": [str(uuid.uuid4()) for _ in range(random.randint(1, 5))],
                "timeline": [
                    {
                        "timestamp": (now - timedelta(hours=i)).isoformat(),
                        "event": f"Investigation event {i+1}",
                        "user": random.choice(self.demo_users)
                    }
                    for i in range(random.randint(2, 8))
                ],
                "evidence": [
                    {
                        "type": "log",
                        "description": "Suspicious process execution log",
                        "collected_at": (now - timedelta(hours=random.randint(1, 24))).isoformat()
                    }
                ],
                "findings": "Investigation findings and analysis would appear here...",
                "root_cause": "Root cause analysis pending..." if template["status"] != "resolved" else "Determined to be credential compromise via phishing",
                "techniques": [{"id": t["id"], "name": t["name"]} for t in techniques],
                "tactics": list(set([t["tactic"] for t in techniques])),
                "created_at": (now - timedelta(days=random.randint(0, 30))).isoformat(),
                "updated_at": (now - timedelta(hours=random.randint(1, 12))).isoformat(),
                "closed_at": (now - timedelta(days=random.randint(1, 5))).isoformat() if template["status"] == "resolved" else None
            }
            investigations.append(investigation)

        # Sort by created_at descending
        investigations.sort(key=lambda x: x["created_at"], reverse=True)
        return investigations

    def get_demo_dashboard_stats(self) -> Dict:
        """Generate demo dashboard statistics"""
        now = datetime.utcnow()

        return {
            "total_events": random.randint(150000, 300000),
            "active_alerts": random.randint(8, 25),
            "open_investigations": random.randint(3, 12),
            "threat_score": random.randint(45, 85),
            "events_last_hour": random.randint(5000, 15000),
            "events_last_24h": random.randint(100000, 250000),
            "critical_alerts": random.randint(2, 8),
            "high_alerts": random.randint(5, 15),
            "medium_alerts": random.randint(10, 30),
            "low_alerts": random.randint(20, 50),
            "top_sources": [
                {"name": host, "count": random.randint(100, 5000)}
                for host in random.sample(self.demo_hostnames, 5)
            ],
            "top_techniques": [
                {"id": t["id"], "name": t["name"], "count": random.randint(5, 50)}
                for t in random.sample(self.demo_techniques, 6)
            ],
            "timestamp": now.isoformat()
        }

    def get_demo_logs(self, limit: int = 100) -> List[Dict]:
        """Generate demo log entries"""
        logs = []
        now = datetime.utcnow()

        log_types = [
            "authentication", "process_creation", "network_connection",
            "file_access", "registry_modification", "powershell_execution"
        ]

        for i in range(limit):
            log = {
                "id": str(uuid.uuid4()),
                "timestamp": (now - timedelta(minutes=random.randint(1, 1440))).isoformat(),
                "log_type": random.choice(log_types),
                "severity": random.choice(["info", "warning", "error", "critical"]),
                "source": random.choice(self.demo_hostnames),
                "user": random.choice(self.demo_users),
                "source_ip": random.choice(self.demo_source_ips),
                "message": f"Demo log event {i+1} - {random.choice(log_types)} activity detected",
                "event_id": random.randint(1000, 9999),
                "details": {
                    "process": random.choice(["powershell.exe", "cmd.exe", "explorer.exe", "svchost.exe"]),
                    "command_line": f"Demo command {i}",
                }
            }
            logs.append(log)

        logs.sort(key=lambda x: x["timestamp"], reverse=True)
        return logs


# Singleton instance
demo_service = DemoDataService()
