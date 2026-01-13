"""Data models for the guardrails system."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from datetime import datetime


class RiskLevel(str, Enum):
    """Risk levels for guardrail violations."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    SAFE = "safe"


class GuardrailType(str, Enum):
    """Types of guardrails."""
    INPUT = "input"
    OUTPUT = "output"
    BOTH = "both"


@dataclass
class GuardrailResult:
    """Result from a guardrail check."""
    passed: bool
    risk_level: RiskLevel
    guardrail_name: str
    message: str
    details: dict = field(default_factory=dict)
    suggestions: list = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class SafetyReport:
    """Complete safety report for a text."""
    text_hash: str
    is_safe: bool
    overall_risk: RiskLevel
    results: list[GuardrailResult]
    blocked: bool
    block_reason: Optional[str]
    processing_time_ms: float
