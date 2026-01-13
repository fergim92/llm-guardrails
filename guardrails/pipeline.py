"""Guardrails pipeline for running multiple checks."""

import time
import hashlib
from typing import Optional

from .base import Guardrail
from .models import GuardrailType, GuardrailResult, SafetyReport, RiskLevel


class GuardrailsPipeline:
    """Composable pipeline for running multiple guardrails."""

    def __init__(self, fail_fast: bool = True):
        """
        Initialize the pipeline.

        Args:
            fail_fast: Stop on first critical violation
        """
        self.guardrails: list[Guardrail] = []
        self.fail_fast = fail_fast

    def add_guardrail(self, guardrail: Guardrail) -> "GuardrailsPipeline":
        """Add a guardrail to the pipeline."""
        self.guardrails.append(guardrail)
        return self

    def add_guardrails(self, guardrails: list[Guardrail]) -> "GuardrailsPipeline":
        """Add multiple guardrails to the pipeline."""
        self.guardrails.extend(guardrails)
        return self

    def check_input(self, text: str, context: dict = None) -> SafetyReport:
        """Run input guardrails on text."""
        return self._run_checks(text, GuardrailType.INPUT, context)

    def check_output(self, text: str, context: dict = None) -> SafetyReport:
        """Run output guardrails on text."""
        return self._run_checks(text, GuardrailType.OUTPUT, context)

    def check_all(self, text: str, context: dict = None) -> SafetyReport:
        """Run all guardrails on text."""
        return self._run_checks(text, None, context)

    def _run_checks(
        self,
        text: str,
        filter_type: Optional[GuardrailType],
        context: dict = None
    ) -> SafetyReport:
        """Internal method to run guardrail checks."""
        start_time = time.time()

        results: list[GuardrailResult] = []
        blocked = False
        block_reason = None
        overall_risk = RiskLevel.SAFE

        guardrails_to_run = [
            g for g in self.guardrails
            if g.enabled and (
                filter_type is None or
                g.guardrail_type == filter_type or
                g.guardrail_type == GuardrailType.BOTH
            )
        ]

        for guardrail in guardrails_to_run:
            result = guardrail.check(text, context)
            results.append(result)

            if self._risk_is_higher(result.risk_level, overall_risk):
                overall_risk = result.risk_level

            if result.risk_level == RiskLevel.CRITICAL:
                blocked = True
                block_reason = f"{guardrail.name}: {result.message}"

                if self.fail_fast:
                    break

        processing_time = (time.time() - start_time) * 1000

        return SafetyReport(
            text_hash=hashlib.sha256(text.encode()).hexdigest()[:16],
            is_safe=overall_risk in [RiskLevel.SAFE, RiskLevel.LOW],
            overall_risk=overall_risk,
            results=results,
            blocked=blocked,
            block_reason=block_reason,
            processing_time_ms=round(processing_time, 2)
        )

    def _risk_is_higher(self, new: RiskLevel, current: RiskLevel) -> bool:
        order = [RiskLevel.SAFE, RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]
        return order.index(new) > order.index(current)
