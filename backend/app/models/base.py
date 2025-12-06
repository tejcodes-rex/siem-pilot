"""
Base schemas for Pydantic models
"""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, UUID4


class TimestampSchema(BaseModel):
    """Base schema with timestamps"""
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class UUIDSchema(BaseModel):
    """Base schema with UUID"""
    id: UUID4

    class Config:
        from_attributes = True
