"""
Health check service for monitoring system components
"""
import logging
from typing import Dict
from sqlalchemy import text
from app.services.elasticsearch_service import ElasticsearchService
from app.services.ollama_service import OllamaService
from app.db.session import engine

logger = logging.getLogger(__name__)


class HealthService:
    """Service for health checks"""

    async def check_database(self) -> Dict[str, any]:
        """Check database connection"""
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return {"status": "healthy", "message": "Database connected"}
        except Exception as e:
            logger.error(f"Database health check failed: {e}")
            return {"status": "unhealthy", "message": str(e)}

    async def check_elasticsearch(self) -> Dict[str, any]:
        """Check Elasticsearch connection"""
        try:
            es_service = ElasticsearchService()
            await es_service.initialize()
            await es_service.close()
            return {"status": "healthy", "message": "Elasticsearch connected"}
        except Exception as e:
            logger.error(f"Elasticsearch health check failed: {e}")
            return {"status": "unhealthy", "message": str(e)}

    async def check_ollama(self) -> Dict[str, any]:
        """Check Ollama LLM service"""
        try:
            ollama_service = OllamaService()
            is_healthy = await ollama_service.check_health()
            if is_healthy:
                return {"status": "healthy", "message": "Ollama LLM ready"}
            else:
                return {"status": "unhealthy", "message": "Ollama model not available"}
        except Exception as e:
            logger.error(f"Ollama health check failed: {e}")
            return {"status": "unhealthy", "message": str(e)}

    async def check_all_components(self) -> Dict[str, any]:
        """Check all system components"""
        db_status = await self.check_database()
        es_status = await self.check_elasticsearch()
        ollama_status = await self.check_ollama()

        all_healthy = all([
            db_status["status"] == "healthy",
            es_status["status"] == "healthy",
            ollama_status["status"] == "healthy"
        ])

        return {
            "healthy": all_healthy,
            "components": {
                "database": db_status,
                "elasticsearch": es_status,
                "ollama": ollama_status
            }
        }
