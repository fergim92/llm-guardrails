"""Base guardrail class."""

from abc import ABC, abstractmethod
from .models import GuardrailType, GuardrailResult


class Guardrail(ABC):
    """Abstract base class for all guardrails."""

    def __init__(self, name: str, guardrail_type: GuardrailType, enabled: bool = True):
        self.name = name
        self.guardrail_type = guardrail_type
        self.enabled = enabled

    @abstractmethod
    def check(self, text: str, context: dict = None) -> GuardrailResult:
        """Check text against this guardrail."""
        pass

    def __repr__(self):
        return f"{self.__class__.__name__}(name='{self.name}', enabled={self.enabled})"
