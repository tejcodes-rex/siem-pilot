"""
Real-time Detection Engine
Monitors Elasticsearch for security events and triggers alerts based on detection rules
"""

import asyncio
import yaml
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any
from loguru import logger
from elasticsearch import AsyncElasticsearch
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.db.session import get_db_engine
from app.core.config import settings


class DetectionEngine:
    def __init__(self):
        self.es_client = AsyncElasticsearch([settings.ELASTICSEARCH_URL])
        self.rules: List[Dict] = []
        self.running = False
        self.last_check = {}  # Track last check time per rule

    async def load_rules(self):
        """Load detection rules from YAML files"""
        rules_dir = Path(__file__).parent.parent.parent / "detection_rules"

        if not rules_dir.exists():
            logger.warning(f"Detection rules directory not found: {rules_dir}")
            return

        self.rules = []
        for rule_file in rules_dir.glob("*.yml"):
            try:
                with open(rule_file, 'r') as f:
                    rule_data = yaml.safe_load(f)
                    if rule_data and 'rules' in rule_data:
                        self.rules.extend(rule_data['rules'])
                        logger.info(f"Loaded {len(rule_data['rules'])} rules from {rule_file.name}")
            except Exception as e:
                logger.error(f"Error loading rule file {rule_file}: {e}")

        logger.info(f"Total detection rules loaded: {len(self.rules)}")

    async def check_rule(self, rule: Dict, db: AsyncSession):
        """Check a single detection rule against Elasticsearch"""
        rule_id = rule.get('id')
        query_config = rule.get('query', {})

        try:
            # Build Elasticsearch query
            index_pattern = query_config.get('index', 'winlogbeat-*')
            conditions = query_config.get('conditions', [])

            # Build query DSL
            must_clauses = []
            for condition in conditions:
                field = condition.get('field')
                operator = condition.get('operator')
                value = condition.get('value')

                if operator == 'equals':
                    must_clauses.append({"term": {field: value}})
                elif operator == 'in':
                    must_clauses.append({"terms": {field: value}})
                elif operator == 'contains':
                    must_clauses.append({"wildcard": {field: f"*{value}*"}})
                elif operator == 'contains_any':
                    should_clauses = [{"wildcard": {field: f"*{v}*"}} for v in value]
                    must_clauses.append({"bool": {"should": should_clauses, "minimum_should_match": 1}})

            # Time range: check events from last 5 minutes
            last_check_time = self.last_check.get(rule_id, datetime.utcnow() - timedelta(minutes=5))
            must_clauses.append({
                "range": {
                    "@timestamp": {
                        "gte": last_check_time.isoformat(),
                        "lte": datetime.utcnow().isoformat()
                    }
                }
            })

            query = {
                "query": {
                    "bool": {
                        "must": must_clauses
                    }
                },
                "size": 100,
                "sort": [{"@timestamp": "desc"}]
            }

            # Execute search
            response = await self.es_client.search(
                index=index_pattern,
                body=query
            )

            hits = response.get('hits', {}).get('hits', [])

            # Check aggregation thresholds
            aggregation = query_config.get('aggregation')
            if aggregation and hits:
                threshold = aggregation.get('threshold', 1)
                if len(hits) >= threshold:
                    # Create alert
                    await self.create_alert(rule, hits, db)
                    logger.info(f"Alert triggered for rule: {rule.get('name')} ({len(hits)} events)")
            elif hits and not aggregation:
                # Simple rule without aggregation - create alert for each hit
                await self.create_alert(rule, hits[:1], db)  # Create one alert per detection
                logger.info(f"Alert triggered for rule: {rule.get('name')}")

            # Update last check time
            self.last_check[rule_id] = datetime.utcnow()

        except Exception as e:
            logger.error(f"Error checking rule {rule_id}: {e}")

    async def create_alert(self, rule: Dict, events: List[Dict], db: AsyncSession):
        """Create an alert in the database"""
        try:
            alert_config = rule.get('alert', {})
            mitre = rule.get('mitre_attack', {})

            # Extract event details for context
            event_data = events[0].get('_source', {})

            # Build title and description
            title = alert_config.get('title', rule.get('name'))
            description = alert_config.get('description', rule.get('description'))

            # Replace placeholders with actual values
            description = description.replace('{{ count }}', str(len(events)))
            if 'winlog' in event_data:
                event_data_fields = event_data.get('winlog', {}).get('event_data', {})
                description = description.replace('{{ user }}', event_data_fields.get('TargetUserName', 'unknown'))
                description = description.replace('{{ source_ip }}', event_data_fields.get('IpAddress', 'unknown'))

            # Map severity
            severity_map = {
                'critical': AlertSeverity.CRITICAL,
                'high': AlertSeverity.HIGH,
                'medium': AlertSeverity.MEDIUM,
                'low': AlertSeverity.LOW
            }
            severity = severity_map.get(rule.get('severity', 'medium'), AlertSeverity.MEDIUM)

            # Check if similar alert already exists (deduplication)
            recent_time = datetime.utcnow() - timedelta(hours=1)
            existing_alert_query = select(Alert).where(
                Alert.title == title,
                Alert.created_at >= recent_time
            )
            result = await db.execute(existing_alert_query)
            existing = result.scalar_one_or_none()

            if existing:
                logger.debug(f"Similar alert already exists: {title}")
                return

            # Create new alert
            new_alert = Alert(
                title=title,
                description=description,
                severity=severity,
                status=AlertStatus.OPEN,
                source=event_data.get('agent', {}).get('hostname', 'unknown'),
                event_count=len(events),
                raw_event=event_data,
                detection_rule=rule.get('id'),
                mitre_tactics=[mitre.get('tactic')] if mitre.get('tactic') else [],
                mitre_techniques=[mitre.get('technique')] if mitre.get('technique') else [],
                recommended_actions=[alert_config.get('recommended_action')] if alert_config.get('recommended_action') else []
            )

            db.add(new_alert)
            await db.commit()
            await db.refresh(new_alert)

            logger.success(f"Created alert: {title} (Severity: {severity.value})")

        except Exception as e:
            logger.error(f"Error creating alert: {e}")
            await db.rollback()

    async def run_detection_loop(self):
        """Main detection loop - runs continuously"""
        self.running = True
        logger.info("Detection Engine started")

        # Load rules
        await self.load_rules()

        # Get database session factory
        engine = get_db_engine()

        while self.running:
            try:
                # Create a new database session for this iteration
                async with AsyncSession(engine) as db:
                    # Check each rule
                    for rule in self.rules:
                        await self.check_rule(rule, db)

                # Wait before next check (30 seconds)
                await asyncio.sleep(30)

            except Exception as e:
                logger.error(f"Error in detection loop: {e}")
                await asyncio.sleep(30)

    async def start(self):
        """Start the detection engine"""
        asyncio.create_task(self.run_detection_loop())

    async def stop(self):
        """Stop the detection engine"""
        self.running = False
        await self.es_client.close()
        logger.info("Detection Engine stopped")


# Global detection engine instance
detection_engine = DetectionEngine()
