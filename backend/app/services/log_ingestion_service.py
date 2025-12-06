"""
Log ingestion service for collecting and processing logs
"""
import logging
import asyncio
from typing import Dict, Any, List, Optional
from pathlib import Path
from datetime import datetime
from app.services.log_parser import LogParser
from app.services.elasticsearch_service import ElasticsearchService
from app.core.config import settings

logger = logging.getLogger(__name__)


class LogIngestionService:
    """Service for ingesting logs from various sources"""

    def __init__(self):
        """Initialize log ingestion service"""
        self.parser = LogParser()
        self.es_service = ElasticsearchService()
        self.buffer: List[Dict[str, Any]] = []
        self.buffer_size = settings.LOG_INGESTION_BATCH_SIZE

    async def initialize(self):
        """Initialize the service"""
        await self.es_service.initialize()
        logger.info("Log ingestion service initialized")

    async def ingest_log_line(
        self,
        log_line: str,
        source: str = "unknown"
    ) -> Dict[str, Any]:
        """
        Ingest a single log line

        Args:
            log_line: Raw log line
            source: Log source identifier

        Returns:
            Parsed log data
        """
        # Parse the log
        parsed_log = await self.parser.parse(log_line, source)

        # Add metadata
        parsed_log["ingestion_time"] = datetime.utcnow().isoformat()

        # Add to buffer
        self.buffer.append(parsed_log)

        # Flush buffer if it reaches the batch size
        if len(self.buffer) >= self.buffer_size:
            await self.flush_buffer()

        return parsed_log

    async def ingest_log_batch(
        self,
        log_lines: List[str],
        source: str = "unknown"
    ) -> Dict[str, int]:
        """
        Ingest multiple log lines

        Args:
            log_lines: List of raw log lines
            source: Log source identifier

        Returns:
            Statistics of ingestion
        """
        parsed_logs = []

        for log_line in log_lines:
            try:
                parsed_log = await self.parser.parse(log_line, source)
                parsed_log["ingestion_time"] = datetime.utcnow().isoformat()
                parsed_logs.append(parsed_log)
            except Exception as e:
                logger.error(f"Failed to parse log line: {e}")

        # Index to Elasticsearch
        if parsed_logs:
            result = await self.es_service.bulk_index_logs(parsed_logs)
            logger.info(f"Ingested {result['success']} logs from {source}")
            return result

        return {"success": 0, "failed": 0}

    async def ingest_from_file(
        self,
        file_path: str,
        source: Optional[str] = None
    ) -> Dict[str, int]:
        """
        Ingest logs from a file

        Args:
            file_path: Path to log file
            source: Log source identifier

        Returns:
            Statistics of ingestion
        """
        if source is None:
            source = Path(file_path).name

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                log_lines = f.readlines()

            return await self.ingest_log_batch(log_lines, source)

        except Exception as e:
            logger.error(f"Failed to ingest from file {file_path}: {e}")
            return {"success": 0, "failed": len(log_lines) if 'log_lines' in locals() else 0}

    async def watch_directory(
        self,
        directory: str,
        file_pattern: str = "*.log"
    ):
        """
        Watch a directory for new log files

        Args:
            directory: Directory to watch
            file_pattern: File pattern to match
        """
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler

        class LogFileHandler(FileSystemEventHandler):
            def __init__(self, ingestion_service):
                self.ingestion_service = ingestion_service

            def on_modified(self, event):
                if not event.is_directory and event.src_path.endswith('.log'):
                    asyncio.create_task(
                        self.ingestion_service.ingest_from_file(event.src_path)
                    )

        event_handler = LogFileHandler(self)
        observer = Observer()
        observer.schedule(event_handler, directory, recursive=True)
        observer.start()

        logger.info(f"Watching directory {directory} for log files")

        try:
            while True:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            observer.stop()
        observer.join()

    async def flush_buffer(self):
        """Flush buffered logs to Elasticsearch"""
        if not self.buffer:
            return

        result = await self.es_service.bulk_index_logs(self.buffer)
        logger.debug(f"Flushed {result['success']} logs from buffer")

        self.buffer = []

    async def close(self):
        """Close the service and flush remaining logs"""
        await self.flush_buffer()
        await self.es_service.close()
        logger.info("Log ingestion service closed")
