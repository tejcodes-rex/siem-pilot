"""
Main API router for v1
"""
from fastapi import APIRouter
from app.api.v1.endpoints import auth, query, alerts, investigations, reports, logs, windows_events

api_router = APIRouter()

# Include endpoint routers
api_router.include_router(auth.router, prefix="/auth", tags=["authentication"])
api_router.include_router(query.router, prefix="/query", tags=["natural language query"])
api_router.include_router(windows_events.router, tags=["Windows Security Events"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["alerts"])
api_router.include_router(investigations.router, prefix="/investigations", tags=["investigations"])
api_router.include_router(reports.router, prefix="/reports", tags=["reports"])
api_router.include_router(logs.router, prefix="/logs", tags=["logs"])
