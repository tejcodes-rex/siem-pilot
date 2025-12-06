"""Severity mapping utilities for consistent severity handling across the system."""
from enum import Enum
from typing import Union, Optional


class SeverityLevel(str, Enum):
    """Standard severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Syslog priority to severity mapping
SYSLOG_PRIORITY_MAP = {
    0: "critical",  # emergency
    1: "critical",  # alert
    2: "critical",  # critical
    3: "high",      # error
    4: "medium",    # warning
    5: "low",       # notice
    6: "info",      # informational
    7: "info",      # debug
}

# String severity normalization
SEVERITY_NORMALIZATION_MAP = {
    # Critical variants
    "emergency": "critical",
    "emerg": "critical",
    "alert": "critical",
    "crit": "critical",
    "critical": "critical",
    "fatal": "critical",

    # High variants
    "error": "high",
    "err": "high",
    "high": "high",
    "severe": "high",

    # Medium variants
    "warning": "medium",
    "warn": "medium",
    "medium": "medium",
    "moderate": "medium",

    # Low variants
    "notice": "low",
    "low": "low",
    "minor": "low",

    # Info variants
    "info": "info",
    "informational": "info",
    "debug": "info",
    "trace": "info",
}

# Severity to numeric score (for threat scoring)
SEVERITY_SCORES = {
    "critical": 95,
    "high": 75,
    "medium": 50,
    "low": 30,
    "info": 10,
}


def normalize_severity(severity: Union[str, int, None]) -> str:
    """Normalize severity from various formats to standard levels.

    Args:
        severity: Severity as string, syslog priority number, or None

    Returns:
        Normalized severity level (critical, high, medium, low, info)
    """
    if severity is None:
        return "info"

    # Handle numeric syslog priorities
    if isinstance(severity, int):
        return SYSLOG_PRIORITY_MAP.get(severity, "info")

    # Handle string severities
    severity_lower = str(severity).lower().strip()
    return SEVERITY_NORMALIZATION_MAP.get(severity_lower, "info")


def severity_to_score(severity: str) -> int:
    """Convert severity level to numeric score.

    Args:
        severity: Severity level string

    Returns:
        Numeric score (0-100)
    """
    normalized = normalize_severity(severity)
    return SEVERITY_SCORES.get(normalized, 10)


def score_to_severity(score: int) -> str:
    """Convert numeric score to severity level.

    Args:
        score: Numeric score (0-100)

    Returns:
        Severity level string
    """
    if score >= 90:
        return "critical"
    elif score >= 70:
        return "high"
    elif score >= 40:
        return "medium"
    elif score >= 20:
        return "low"
    else:
        return "info"


def compare_severity(severity1: str, severity2: str) -> int:
    """Compare two severity levels.

    Args:
        severity1: First severity level
        severity2: Second severity level

    Returns:
        -1 if severity1 < severity2
        0 if severity1 == severity2
        1 if severity1 > severity2
    """
    score1 = severity_to_score(severity1)
    score2 = severity_to_score(severity2)

    if score1 < score2:
        return -1
    elif score1 > score2:
        return 1
    else:
        return 0


def is_high_severity(severity: str) -> bool:
    """Check if severity is high or critical.

    Args:
        severity: Severity level

    Returns:
        True if severity is high or critical
    """
    score = severity_to_score(severity)
    return score >= 70
