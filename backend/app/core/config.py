"""
Application configuration management using Pydantic Settings
"""
from typing import List
from pydantic_settings import BaseSettings
from pydantic import field_validator


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""

    # Application
    APP_NAME: str = "SIEM-Pilot"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    LOG_LEVEL: str = "INFO"

    # API Configuration
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000
    API_WORKERS: int = 4

    # Security
    SECRET_KEY: str = "change-this-to-a-random-secret-key-in-production"
    JWT_SECRET_KEY: str = "change-this-jwt-secret-key-in-production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    # Database - PostgreSQL
    DATABASE_URL: str = "postgresql://siem_user:siem_password@localhost:5432/siem_db"
    DATABASE_POOL_SIZE: int = 10
    DATABASE_MAX_OVERFLOW: int = 20

    # Elasticsearch
    ELASTICSEARCH_URL: str = "http://localhost:9200"
    ELASTICSEARCH_INDEX_PREFIX: str = "siem-logs"
    ELASTICSEARCH_BULK_SIZE: int = 1000
    ELASTICSEARCH_USERNAME: str = ""
    ELASTICSEARCH_PASSWORD: str = ""

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_CACHE_TTL: int = 3600

    # Groq LLM API
    GROQ_API_KEY: str = ""
    LLM_MODEL: str = "llama-3.3-70b-versatile"  # Other options: llama-3.1-8b-instant, mixtral-8x7b-32768, gemma2-9b-it
    LLM_TEMPERATURE: float = 0.3
    LLM_MAX_TOKENS: int = 2048
    LLM_TIMEOUT: int = 30

    # Wazuh Integration
    WAZUH_ENABLED: bool = False
    WAZUH_API_URL: str = ""
    WAZUH_USERNAME: str = ""
    WAZUH_PASSWORD: str = ""
    WAZUH_VERIFY_SSL: bool = False

    # Log Ingestion
    LOG_INGESTION_ENABLED: bool = True
    LOG_INGESTION_PATH: str = "/var/log/siem/"
    LOG_INGESTION_BATCH_SIZE: int = 500
    LOG_INGESTION_INTERVAL: int = 10

    # Threat Detection
    THREAT_DETECTION_ENABLED: bool = True
    SIGMA_RULES_PATH: str = "./rules/sigma/"
    ANOMALY_DETECTION_ENABLED: bool = True
    THREAT_SCORE_THRESHOLD: int = 70

    # Alerting
    ALERT_RETENTION_DAYS: int = 90
    EMAIL_ALERTS_ENABLED: bool = False
    SMTP_SERVER: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    ALERT_EMAIL_FROM: str = ""
    ALERT_EMAIL_TO: str = ""

    # Reporting
    REPORT_OUTPUT_PATH: str = "./reports/"
    REPORT_RETENTION_DAYS: int = 365

    # MITRE ATT&CK
    MITRE_ATTACK_DATA_PATH: str = "./data/mitre-attack/"

    # Frontend
    FRONTEND_URL: str = "http://localhost:3000"
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]

    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 60
    RATE_LIMIT_PER_HOUR: int = 1000

    # Monitoring
    METRICS_ENABLED: bool = True
    METRICS_PORT: int = 9090

    # Data Retention
    LOG_RETENTION_DAYS: int = 180
    INVESTIGATION_RETENTION_DAYS: int = 365

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v):
        """Parse CORS origins from string or list"""
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",")]
        return v

    class Config:
        env_file = ".env"
        case_sensitive = True


# Create global settings instance
settings = Settings()
