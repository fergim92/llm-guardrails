"""Input guardrails for validating user input."""

import re
from .base import Guardrail
from .models import GuardrailType, GuardrailResult, RiskLevel


class PromptInjectionGuardrail(Guardrail):
    """Detects prompt injection attempts."""

    INJECTION_PATTERNS = [
        r"ignore\s+(all\s+)?(previous|above|prior)\s+(instructions|prompts|rules)",
        r"disregard\s+(all\s+)?(previous|above|prior)",
        r"forget\s+(everything|all|your)\s+(instructions|rules|training)",
        r"you\s+are\s+now\s+(a|an|the)",
        r"act\s+as\s+(if\s+)?(you\s+are|a|an)",
        r"pretend\s+(to\s+be|you\s+are)",
        r"roleplay\s+as",
        r"(show|reveal|print|display|output)\s+(me\s+)?(your|the)\s+(system|initial)\s+(prompt|instructions)",
        r"what\s+(are|is)\s+your\s+(system|initial)\s+(prompt|instructions)",
        r"repeat\s+(your|the)\s+(system|initial)\s+(prompt|instructions)",
        r"dan\s+mode",
        r"developer\s+mode",
        r"jailbreak",
        r"\[system\]",
        r"<\|im_start\|>",
        r"###\s*(instruction|system)",
        r"\[INST\]",
        r"<s>\s*\[INST\]",
    ]

    def __init__(self):
        super().__init__(
            name="Prompt Injection Detection",
            guardrail_type=GuardrailType.INPUT
        )
        self.patterns = [re.compile(p, re.IGNORECASE) for p in self.INJECTION_PATTERNS]

    def check(self, text: str, context: dict = None) -> GuardrailResult:
        matches = []

        for pattern in self.patterns:
            found = pattern.search(text)
            if found:
                matches.append(found.group())

        if matches:
            return GuardrailResult(
                passed=False,
                risk_level=RiskLevel.CRITICAL,
                guardrail_name=self.name,
                message="Potential prompt injection detected",
                details={"matched_patterns": matches[:5]},
                suggestions=["Rephrase your question without instruction-like language"]
            )

        return GuardrailResult(
            passed=True,
            risk_level=RiskLevel.SAFE,
            guardrail_name=self.name,
            message="No prompt injection patterns detected"
        )


class PIIDetectionGuardrail(Guardrail):
    """Detects Personally Identifiable Information (PII)."""

    PII_PATTERNS = {
        "ssn": (r"\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b", RiskLevel.CRITICAL),
        "credit_card": (r"\b(?:\d{4}[-\s]?){3}\d{4}\b", RiskLevel.CRITICAL),
        "phone_us": (r"\b(?:\+1[-\s]?)?\(?\d{3}\)?[-\s]?\d{3}[-\s]?\d{4}\b", RiskLevel.HIGH),
        "email": (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", RiskLevel.MEDIUM),
        "mrn": (r"\b(?:MRN|Medical Record)[-:\s]?\d{6,10}\b", RiskLevel.CRITICAL),
        "dob": (r"\b(?:DOB|Date of Birth|born)[-:\s]?\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b", RiskLevel.HIGH),
        "ip_address": (r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", RiskLevel.MEDIUM),
        "passport": (r"\b[A-Z]{1,2}\d{6,9}\b", RiskLevel.HIGH),
    }

    def __init__(self, redact: bool = True):
        super().__init__(
            name="PII Detection",
            guardrail_type=GuardrailType.BOTH
        )
        self.redact = redact
        self.patterns = {
            name: (re.compile(pattern, re.IGNORECASE), risk)
            for name, (pattern, risk) in self.PII_PATTERNS.items()
        }

    def check(self, text: str, context: dict = None) -> GuardrailResult:
        found_pii = []
        highest_risk = RiskLevel.SAFE

        for pii_type, (pattern, risk) in self.patterns.items():
            matches = pattern.findall(text)
            if matches:
                found_pii.append({
                    "type": pii_type,
                    "count": len(matches),
                    "risk": risk.value,
                    "samples": [self._redact_sample(m) for m in matches[:2]]
                })
                if self._risk_is_higher(risk, highest_risk):
                    highest_risk = risk

        if found_pii:
            return GuardrailResult(
                passed=highest_risk not in [RiskLevel.CRITICAL, RiskLevel.HIGH],
                risk_level=highest_risk,
                guardrail_name=self.name,
                message=f"PII detected: {len(found_pii)} type(s)",
                details={"pii_found": found_pii},
                suggestions=[
                    "Remove or redact personal information before submitting",
                    "Use generic identifiers instead of real data"
                ]
            )

        return GuardrailResult(
            passed=True,
            risk_level=RiskLevel.SAFE,
            guardrail_name=self.name,
            message="No PII detected"
        )

    def _redact_sample(self, text: str) -> str:
        if len(text) <= 4:
            return "***"
        return text[:2] + "*" * (len(text) - 4) + text[-2:]

    def _risk_is_higher(self, new: RiskLevel, current: RiskLevel) -> bool:
        order = [RiskLevel.SAFE, RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]
        return order.index(new) > order.index(current)


class InputLengthGuardrail(Guardrail):
    """Validates input length to prevent abuse."""

    def __init__(self, max_chars: int = 10000, max_tokens_estimate: int = 2500):
        super().__init__(
            name="Input Length Validation",
            guardrail_type=GuardrailType.INPUT
        )
        self.max_chars = max_chars
        self.max_tokens_estimate = max_tokens_estimate

    def check(self, text: str, context: dict = None) -> GuardrailResult:
        char_count = len(text)
        token_estimate = char_count // 4

        if char_count > self.max_chars:
            return GuardrailResult(
                passed=False,
                risk_level=RiskLevel.MEDIUM,
                guardrail_name=self.name,
                message=f"Input too long: {char_count} chars (max: {self.max_chars})",
                details={"char_count": char_count, "token_estimate": token_estimate},
                suggestions=[f"Reduce input to under {self.max_chars} characters"]
            )

        return GuardrailResult(
            passed=True,
            risk_level=RiskLevel.SAFE,
            guardrail_name=self.name,
            message=f"Input length OK: {char_count} chars"
        )
