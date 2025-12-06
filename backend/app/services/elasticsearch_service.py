"""
Elasticsearch service for log storage and search
"""
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime
from elasticsearch import AsyncElasticsearch
from elasticsearch.helpers import async_bulk
from app.core.config import settings
from app.utils.query_builder import add_time_range_to_query

logger = logging.getLogger(__name__)


class ElasticsearchService:
    """Service for Elasticsearch operations"""

    def __init__(self):
        """Initialize Elasticsearch client"""
        self.client: Optional[AsyncElasticsearch] = None
        self.index_prefix = settings.ELASTICSEARCH_INDEX_PREFIX

    async def initialize(self):
        """Initialize Elasticsearch connection"""
        auth = None
        if settings.ELASTICSEARCH_USERNAME and settings.ELASTICSEARCH_PASSWORD:
            auth = (settings.ELASTICSEARCH_USERNAME, settings.ELASTICSEARCH_PASSWORD)

        self.client = AsyncElasticsearch(
            [settings.ELASTICSEARCH_URL],
            basic_auth=auth,
            verify_certs=False,
            ssl_show_warn=False
        )

        # Check connection
        if await self.client.ping():
            logger.info("Successfully connected to Elasticsearch")
            await self.create_index_templates()
        else:
            logger.error("Failed to connect to Elasticsearch")
            raise ConnectionError("Cannot connect to Elasticsearch")

    async def close(self):
        """Close Elasticsearch connection"""
        if self.client:
            await self.client.close()

    async def create_index_templates(self):
        """Create index templates for log storage"""
        template = {
            "index_patterns": [f"{self.index_prefix}-*"],
            "template": {
                "settings": {
                    "number_of_shards": 1,
                    "number_of_replicas": 0,
                    "refresh_interval": "5s"
                },
                "mappings": {
                    "properties": {
                        "timestamp": {"type": "date"},
                        "message": {"type": "text"},
                        "source": {"type": "keyword"},
                        "hostname": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "log_type": {"type": "keyword"},
                        "source_ip": {"type": "ip"},
                        "destination_ip": {"type": "ip"},
                        "username": {"type": "keyword"},
                        "process": {"type": "keyword"},
                        "pid": {"type": "integer"},
                        "event_id": {"type": "keyword"},
                        "raw": {"type": "text"},
                        "parsed": {"type": "object"},
                        "normalized": {"type": "object"},
                        "enriched": {"type": "object"},
                        "threat_intel": {"type": "object"},
                        "geo": {"type": "geo_point"}
                    }
                }
            }
        }

        try:
            await self.client.indices.put_index_template(
                name=f"{self.index_prefix}-template",
                body=template
            )
            logger.info("Created Elasticsearch index template")
        except Exception as e:
            logger.error(f"Failed to create index template: {e}")

    def get_index_name(self, date: Optional[datetime] = None) -> str:
        """Get index name for a specific date"""
        if date is None:
            date = datetime.utcnow()
        return f"{self.index_prefix}-{date.strftime('%Y.%m.%d')}"

    async def index_log(self, log_data: Dict[str, Any]) -> str:
        """
        Index a single log entry

        Args:
            log_data: Log data dictionary

        Returns:
            Document ID
        """
        index_name = self.get_index_name()

        # Ensure timestamp exists
        if "timestamp" not in log_data:
            log_data["timestamp"] = datetime.utcnow().isoformat()

        response = await self.client.index(
            index=index_name,
            document=log_data
        )

        return response["_id"]

    async def bulk_index_logs(self, logs: List[Dict[str, Any]]) -> Dict[str, int]:
        """
        Bulk index multiple log entries

        Args:
            logs: List of log data dictionaries

        Returns:
            Statistics of indexed logs
        """
        actions = []
        for log in logs:
            if "timestamp" not in log:
                log["timestamp"] = datetime.utcnow().isoformat()

            index_name = self.get_index_name()
            actions.append({
                "_index": index_name,
                "_source": log
            })

        success, failed = await async_bulk(self.client, actions)

        logger.info(f"Bulk indexed {success} logs, {len(failed)} failed")
        return {"success": success, "failed": len(failed)}

    async def search_logs(
        self,
        query: Optional[Dict] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        size: int = 100,
        sort: List[Dict] = None,
        indices: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Search logs with optional filters

        Args:
            query: Elasticsearch query DSL
            start_time: Start time filter
            end_time: End time filter
            size: Maximum number of results
            sort: Sort configuration
            indices: Index pattern to search (default: siem-logs and winlogbeat)

        Returns:
            Search results
        """
        if query is None:
            query = {"match_all": {}}

        # Add time range filter using utility (supports both @timestamp and timestamp)
        # Try @timestamp first (winlogbeat), fallback to timestamp (siem-logs)
        if start_time or end_time:
            query = add_time_range_to_query(query, start_time, end_time, "@timestamp")

        if sort is None:
            # Try both timestamp fields
            sort = [
                {"@timestamp": {"order": "desc", "unmapped_type": "date"}},
                {"timestamp": {"order": "desc", "unmapped_type": "date"}}
            ]

        search_body = {
            "query": query,
            "size": size,
            "sort": sort
        }

        # Search both SIEM logs and real Windows events by default
        if indices is None:
            indices = f"{self.index_prefix}*,winlogbeat-*"

        response = await self.client.search(
            index=indices,
            body=search_body
        )

        return {
            "total": response["hits"]["total"]["value"],
            "hits": [hit["_source"] for hit in response["hits"]["hits"]]
        }

    async def aggregate_logs(
        self,
        field: str,
        query: Optional[Dict] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        size: int = 10,
        indices: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Aggregate logs by field

        Args:
            field: Field to aggregate on
            query: Elasticsearch query DSL
            start_time: Start time filter
            end_time: End time filter
            size: Maximum number of buckets
            indices: Index pattern to search (default: siem-logs and winlogbeat)

        Returns:
            Aggregation results
        """
        if query is None:
            query = {"match_all": {}}

        # Add time range filter using utility
        if start_time or end_time:
            query = add_time_range_to_query(query, start_time, end_time, "@timestamp")

        search_body = {
            "query": query,
            "size": 0,
            "aggs": {
                "top_values": {
                    "terms": {
                        "field": field,
                        "size": size
                    }
                }
            }
        }

        # Search both SIEM logs and real Windows events by default
        if indices is None:
            indices = f"{self.index_prefix}*,winlogbeat-*"

        response = await self.client.search(
            index=indices,
            body=search_body
        )

        buckets = response["aggregations"]["top_values"]["buckets"]
        return {
            "field": field,
            "total": len(buckets),
            "buckets": [
                {"key": b["key"], "count": b["doc_count"]}
                for b in buckets
            ]
        }

    async def get_log_by_id(self, doc_id: str, index: Optional[str] = None) -> Optional[Dict]:
        """
        Get a specific log by document ID

        Args:
            doc_id: Document ID
            index: Index name (optional)

        Returns:
            Log data or None if not found
        """
        try:
            if index is None:
                index = f"{self.index_prefix}-*"

            response = await self.client.get(
                index=index,
                id=doc_id
            )
            return response["_source"]
        except Exception as e:
            logger.error(f"Failed to get log by ID {doc_id}: {e}")
            return None
