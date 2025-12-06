"""
Main FastAPI application entry point for SIEM-Pilot
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
import logging

from app.core.config import settings
from app.core.logging_config import setup_logging
from app.api.v1.router import api_router
from app.db.session import engine, init_db
from app.services.elasticsearch_service import ElasticsearchService
from app.services.ollama_service import OllamaService
from app.services.detection_engine import detection_engine

# Setup logging
setup_logging()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan events for application startup and shutdown"""
    # Startup
    logger.info("Starting SIEM-Pilot...")

    # Initialize database
    await init_db()
    logger.info("Database initialized")

    # Initialize Elasticsearch
    es_service = ElasticsearchService()
    await es_service.initialize()
    logger.info("Elasticsearch initialized")

    # Initialize Groq LLM
    ollama_service = OllamaService()
    await ollama_service.check_health()
    logger.info(f"Groq LLM initialized with model: {settings.LLM_MODEL}")

    # Start Detection Engine
    await detection_engine.start()
    logger.info("Detection Engine started")

    logger.info("Application startup complete")

    yield

    # Shutdown
    logger.info("Shutting down SIEM-Pilot...")
    await detection_engine.stop()
    await es_service.close()
    logger.info("Application shutdown complete")


# Create FastAPI application
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="SIEM-Pilot - Your AI Copilot for Security Operations",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# GZip Middleware
app.add_middleware(GZipMiddleware, minimum_size=1000)


@app.get("/", tags=["health"])
async def root():
    """Root endpoint"""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "operational",
        "docs": "/docs"
    }


@app.get("/health", tags=["health"])
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "version": settings.APP_VERSION,
        "database": "connected",
        "elasticsearch": "connected",
        "llm": "ready"
    }


@app.get("/api/health", tags=["health"])
async def api_health():
    """API health check with detailed component status"""
    from app.services.health_service import HealthService

    health_service = HealthService()
    status = await health_service.check_all_components()

    return JSONResponse(
        status_code=200 if status["healthy"] else 503,
        content=status
    )


# Include API router
app.include_router(api_router, prefix="/api/v1")


@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Global exception handler"""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "message": str(exc) if settings.DEBUG else "An unexpected error occurred"
        }
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=settings.DEBUG,
        workers=1 if settings.DEBUG else settings.API_WORKERS,
        log_level=settings.LOG_LEVEL.lower()
    )
