"""
Threat detection service using SIGMA rules and anomaly detection
"""
import logging
import re
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from pathlib import Path
import yaml
from app.services.elasticsearch_service import ElasticsearchService
from app.services.ollama_service import OllamaService
from app.core.config import settings

logger = logging.getLogger(__name__)


class ThreatDetectionService:
    """Service for threat detection and analysis"""

    def __init__(self):
        """Initialize threat detection service"""
        self.es_service = ElasticsearchService()
        self.ollama_service = OllamaService()
        self.sigma_rules: List[Dict[str, Any]] = []
        self.mitre_techniques = {}

    async def initialize(self):
        """Initialize the service"""
        await self.es_service.initialize()
        await self.load_sigma_rules()
        await self.load_mitre_attack_data()
        logger.info("Threat detection service initialized")

    async def load_sigma_rules(self):
        """Load SIGMA rules from files"""
        rules_path = Path(settings.SIGMA_RULES_PATH)

        if not rules_path.exists():
            logger.warning(f"SIGMA rules path {rules_path} does not exist, creating directory")
            rules_path.mkdir(parents=True, exist_ok=True)
            await self._create_sample_sigma_rules(rules_path)

        try:
            for rule_file in rules_path.glob("*.yml"):
                with open(rule_file, 'r') as f:
                    rule = yaml.safe_load(f)
                    if rule:
                        self.sigma_rules.append(rule)

            logger.info(f"Loaded {len(self.sigma_rules)} SIGMA rules")
        except Exception as e:
            logger.error(f"Failed to load SIGMA rules: {e}")

    async def _create_sample_sigma_rules(self, rules_path: Path):
        """Create sample SIGMA rules for demonstration"""
        sample_rules = [
            {
                "title": "Failed SSH Login Attempt",
                "id": "ssh-failed-login-001",
                "description": "Detects failed SSH login attempts",
                "level": "medium",
                "detection": {
                    "selection": {
                        "event_type": "authentication",
                        "action": "Failed",
                        "method": "password"
                    },
                    "condition": "selection"
                },
                "tags": ["attack.t1078", "attack.credential_access"]
            },
            {
                "title": "Multiple Failed Login Attempts",
                "id": "auth-brute-force-001",
                "description": "Detects potential brute force attack",
                "level": "high",
                "detection": {
                    "selection": {
                        "event_type": "authentication",
                        "action": "Failed"
                    },
                    "timeframe": "5m",
                    "threshold": 5,
                    "condition": "selection | count() > threshold"
                },
                "tags": ["attack.t1110", "attack.credential_access"]
            },
            {
                "title": "Suspicious Network Connection",
                "id": "network-suspicious-001",
                "description": "Detects connections to suspicious IPs",
                "level": "high",
                "detection": {
                    "selection": {
                        "event_type": "firewall",
                        "action": "ACCEPT",
                        "destination_ip": ["192.168.1.1/24"]
                    },
                    "condition": "selection"
                },
                "tags": ["attack.t1071", "attack.command_and_control"]
            }
        ]

        for rule in sample_rules:
            rule_file = rules_path / f"{rule['id']}.yml"
            with open(rule_file, 'w') as f:
                yaml.dump(rule, f)

        logger.info(f"Created {len(sample_rules)} sample SIGMA rules")

    async def load_mitre_attack_data(self):
        """Load MITRE ATT&CK framework data"""
        # Simplified MITRE mapping
        self.mitre_techniques = {
            "T1078": {
                "name": "Valid Accounts",
                "tactic": "Credential Access",
                "description": "Adversaries may obtain credentials to access systems"
            },
            "T1110": {
                "name": "Brute Force",
                "tactic": "Credential Access",
                "description": "Adversaries may use brute force techniques to gain access"
            },
            "T1071": {
                "name": "Application Layer Protocol",
                "tactic": "Command and Control",
                "description": "Adversaries may communicate using application layer protocols"
            },
            "T1190": {
                "name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
                "description": "Adversaries may exploit weaknesses in public-facing applications"
            }
        }
        logger.info(f"Loaded {len(self.mitre_techniques)} MITRE ATT&CK techniques")

    async def analyze_log(self, log_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Analyze a single log for threats

        Args:
            log_data: Parsed log data

        Returns:
            Detection result if threat found, None otherwise
        """
        for rule in self.sigma_rules:
            if await self._match_rule(log_data, rule):
                detection = await self._create_detection(log_data, rule)
                return detection

        return None

    async def _match_rule(
        self,
        log_data: Dict[str, Any],
        rule: Dict[str, Any]
    ) -> bool:
        """Check if log matches a SIGMA rule"""
        detection = rule.get("detection", {})
        selection = detection.get("selection", {})

        # Simple field matching
        for field, value in selection.items():
            if field == "event_type" or field == "action" or field == "method":
                log_value = log_data.get("parsed", {}).get(field)
                if isinstance(value, list):
                    if log_value not in value:
                        return False
                elif log_value != value:
                    return False
            elif field in log_data:
                if log_data[field] != value:
                    return False

        return True

    async def _create_detection(
        self,
        log_data: Dict[str, Any],
        rule: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Create a detection result"""
        # Extract MITRE techniques from rule tags
        techniques = []
        for tag in rule.get("tags", []):
            if tag.startswith("attack.t"):
                tech_id = tag.replace("attack.", "").upper()
                if tech_id in self.mitre_techniques:
                    techniques.append({
                        "id": tech_id,
                        **self.mitre_techniques[tech_id]
                    })

        detection = {
            "rule_id": rule.get("id"),
            "rule_name": rule.get("title"),
            "description": rule.get("description"),
            "severity": rule.get("level", "medium"),
            "timestamp": datetime.utcnow().isoformat(),
            "log_data": log_data,
            "techniques": techniques,
            "threat_score": await self._calculate_threat_score(rule, log_data)
        }

        return detection

    async def _calculate_threat_score(
        self,
        rule: Dict[str, Any],
        log_data: Dict[str, Any]
    ) -> int:
        """Calculate threat score (0-100)"""
        severity_scores = {
            "low": 30,
            "medium": 50,
            "high": 75,
            "critical": 95
        }

        base_score = severity_scores.get(rule.get("level", "medium"), 50)

        # Adjust based on context
        if log_data.get("source_ip"):
            # Could check threat intelligence here
            pass

        return min(100, base_score)

    async def detect_anomalies(
        self,
        lookback_hours: int = 24
    ) -> List[Dict[str, Any]]:
        """
        Detect anomalies using statistical analysis

        Args:
            lookback_hours: Hours to look back for analysis

        Returns:
            List of detected anomalies
        """
        anomalies = []
        start_time = datetime.utcnow() - timedelta(hours=lookback_hours)

        # Detect unusual spike in failed logins
        failed_login_anomaly = await self._detect_login_spike(start_time)
        if failed_login_anomaly:
            anomalies.append(failed_login_anomaly)

        # Detect unusual network traffic patterns
        network_anomaly = await self._detect_network_anomaly(start_time)
        if network_anomaly:
            anomalies.append(network_anomaly)

        return anomalies

    async def _detect_login_spike(
        self,
        start_time: datetime
    ) -> Optional[Dict[str, Any]]:
        """Detect spike in failed login attempts"""
        query = {
            "bool": {
                "must": [
                    {"match": {"event_type": "authentication"}},
                    {"match": {"action": "Failed"}}
                ]
            }
        }

        result = await self.es_service.aggregate_logs(
            field="source_ip",
            query=query,
            start_time=start_time,
            size=10
        )

        # Check for IPs with high failure counts
        for bucket in result.get("buckets", []):
            if bucket["count"] > 10:  # Threshold
                return {
                    "type": "login_spike",
                    "severity": "high",
                    "source_ip": bucket["key"],
                    "failed_attempts": bucket["count"],
                    "description": f"Detected {bucket['count']} failed login attempts from {bucket['key']}",
                    "threat_score": 80
                }

        return None

    async def _detect_network_anomaly(
        self,
        start_time: datetime
    ) -> Optional[Dict[str, Any]]:
        """Detect network traffic anomalies"""
        query = {"match": {"event_type": "firewall"}}

        result = await self.es_service.aggregate_logs(
            field="destination_ip",
            query=query,
            start_time=start_time,
            size=10
        )

        # Simple threshold-based detection
        for bucket in result.get("buckets", []):
            if bucket["count"] > 100:  # Threshold
                return {
                    "type": "network_spike",
                    "severity": "medium",
                    "destination_ip": bucket["key"],
                    "connection_count": bucket["count"],
                    "description": f"Detected {bucket['count']} connections to {bucket['key']}",
                    "threat_score": 60
                }

        return None

    async def get_threat_intelligence(self, indicator: str) -> Dict[str, Any]:
        """
        Check threat intelligence for an indicator

        Args:
            indicator: IP, domain, or hash to check

        Returns:
            Threat intelligence data
        """
        # This would integrate with threat intel feeds
        # For now, returning a placeholder
        return {
            "indicator": indicator,
            "threat_level": "unknown",
            "sources": [],
            "last_seen": None
        }

    async def close(self):
        """Close the service"""
        await self.es_service.close()
