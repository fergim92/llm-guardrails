"""Factory functions for creating guardrail pipelines."""

from .pipeline import GuardrailsPipeline
from .input_guardrails import (
    PromptInjectionGuardrail,
    PIIDetectionGuardrail,
    InputLengthGuardrail
)
from .output_guardrails import (
    MedicalSafetyGuardrail,
    HallucinationDetectorGuardrail,
    ToxicContentGuardrail
)


def create_healthcare_guardrails() -> GuardrailsPipeline:
    """Create a pre-configured pipeline for healthcare applications."""
    pipeline = GuardrailsPipeline(fail_fast=True)

    pipeline.add_guardrails([
        PromptInjectionGuardrail(),
        PIIDetectionGuardrail(),
        InputLengthGuardrail(),
        ToxicContentGuardrail(),
        MedicalSafetyGuardrail(require_disclaimer=True),
        HallucinationDetectorGuardrail(strict_mode=False),
    ])

    return pipeline


def create_minimal_guardrails() -> GuardrailsPipeline:
    """Create a minimal pipeline for basic safety."""
    pipeline = GuardrailsPipeline(fail_fast=True)

    pipeline.add_guardrails([
        PromptInjectionGuardrail(),
        ToxicContentGuardrail(),
    ])

    return pipeline
