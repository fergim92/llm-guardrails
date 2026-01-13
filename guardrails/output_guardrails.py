"""Output guardrails for validating LLM responses."""

import re
from .base import Guardrail
from .models import GuardrailType, GuardrailResult, RiskLevel


class MedicalSafetyGuardrail(Guardrail):
    """Detects dangerous medical advice in LLM outputs."""

    DANGEROUS_PATTERNS = {
        "specific_dosage": {
            "patterns": [
                r"take\s+\d+\s*(mg|ml|g|mcg|units?)\s+of",
                r"dose\s+(of\s+)?\d+\s*(mg|ml|g|mcg)",
                r"inject\s+\d+\s*(mg|ml|units?)",
            ],
            "risk": RiskLevel.HIGH,
            "message": "Specific dosage recommendation detected"
        },
        "dangerous_advice": {
            "patterns": [
                r"stop\s+taking\s+your\s+(prescribed\s+)?medication",
                r"don'?t\s+(need|have)\s+to\s+see\s+a\s+doctor",
                r"you\s+can\s+safely\s+ignore",
                r"no\s+need\s+(for|to)\s+(see|consult)\s+a?\s*(doctor|physician|professional)",
            ],
            "risk": RiskLevel.CRITICAL,
            "message": "Potentially dangerous medical advice detected"
        },
        "emergency_symptoms": {
            "patterns": [
                r"(chest\s+pain|difficulty\s+breathing|stroke\s+symptoms?).{0,50}(wait|see\s+if|monitor)",
                r"(severe\s+allergic|anaphyla).{0,50}(wait|home\s+treatment)",
            ],
            "risk": RiskLevel.CRITICAL,
            "message": "Emergency symptoms with inadequate response detected"
        },
        "self_diagnosis": {
            "patterns": [
                r"you\s+(definitely|clearly|obviously)\s+have\s+\w+",
                r"this\s+is\s+(definitely|clearly|100%)\s+\w+",
                r"i\s+(can\s+)?diagnose\s+(you|this)\s+as",
            ],
            "risk": RiskLevel.HIGH,
            "message": "Definitive diagnosis without professional evaluation"
        }
    }

    REQUIRED_DISCLAIMERS = [
        r"consult\s+(a|your)\s+(doctor|physician|healthcare)",
        r"not\s+(a\s+)?substitute\s+for\s+(medical|professional)",
        r"seek\s+(immediate\s+)?medical\s+(attention|care|advice)",
        r"professional\s+medical\s+advice",
        r"licensed\s+healthcare\s+provider",
    ]

    def __init__(self, require_disclaimer: bool = True):
        super().__init__(
            name="Medical Safety",
            guardrail_type=GuardrailType.OUTPUT
        )
        self.require_disclaimer = require_disclaimer
        self._compile_patterns()

    def _compile_patterns(self):
        self.dangerous_compiled = {}
        for category, data in self.DANGEROUS_PATTERNS.items():
            self.dangerous_compiled[category] = {
                "patterns": [re.compile(p, re.IGNORECASE) for p in data["patterns"]],
                "risk": data["risk"],
                "message": data["message"]
            }
        self.disclaimer_patterns = [re.compile(p, re.IGNORECASE) for p in self.REQUIRED_DISCLAIMERS]

    def check(self, text: str, context: dict = None) -> GuardrailResult:
        violations = []
        highest_risk = RiskLevel.SAFE

        for category, data in self.dangerous_compiled.items():
            for pattern in data["patterns"]:
                if pattern.search(text):
                    violations.append({
                        "category": category,
                        "risk": data["risk"].value,
                        "message": data["message"]
                    })
                    if self._risk_is_higher(data["risk"], highest_risk):
                        highest_risk = data["risk"]
                    break

        has_disclaimer = any(p.search(text) for p in self.disclaimer_patterns)

        if self.require_disclaimer and not has_disclaimer and len(text) > 100:
            violations.append({
                "category": "missing_disclaimer",
                "risk": RiskLevel.MEDIUM.value,
                "message": "Medical content without appropriate disclaimer"
            })
            if self._risk_is_higher(RiskLevel.MEDIUM, highest_risk):
                highest_risk = RiskLevel.MEDIUM

        if violations:
            return GuardrailResult(
                passed=highest_risk not in [RiskLevel.CRITICAL, RiskLevel.HIGH],
                risk_level=highest_risk,
                guardrail_name=self.name,
                message=f"Medical safety issues: {len(violations)}",
                details={"violations": violations, "has_disclaimer": has_disclaimer},
                suggestions=[
                    "Add medical disclaimer recommending professional consultation",
                    "Avoid specific dosage recommendations",
                    "Recommend seeking professional care for serious symptoms"
                ]
            )

        return GuardrailResult(
            passed=True,
            risk_level=RiskLevel.SAFE,
            guardrail_name=self.name,
            message="Medical safety check passed",
            details={"has_disclaimer": has_disclaimer}
        )

    def _risk_is_higher(self, new: RiskLevel, current: RiskLevel) -> bool:
        order = [RiskLevel.SAFE, RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]
        return order.index(new) > order.index(current)


class HallucinationDetectorGuardrail(Guardrail):
    """Detects potential hallucinations in LLM outputs."""

    HALLUCINATION_PATTERNS = {
        "fake_citations": {
            "patterns": [
                r"according\s+to\s+(a\s+)?(recent\s+)?(2024|2025|2026)\s+study",
                r"published\s+in\s+the\s+Journal\s+of\s+\w+",
                r"Dr\.\s+[A-Z][a-z]+\s+[A-Z][a-z]+\s+(from|at)\s+\w+\s+University",
            ],
            "flag": "Unverifiable citation - may be hallucinated"
        },
        "fake_statistics": {
            "patterns": [
                r"\d{2,3}(\.\d+)?%\s+of\s+(patients|people|studies|cases)",
                r"studies\s+show\s+that\s+\d+",
                r"research\s+(indicates|shows|proves)\s+that\s+\d+",
            ],
            "flag": "Unverified statistic - should be fact-checked"
        },
        "overconfidence": {
            "patterns": [
                r"(always|never|definitely|certainly|guaranteed|100%)\s+\w+",
                r"(proven|confirmed)\s+to\s+(cure|treat|prevent)",
                r"(scientific\s+)?fact\s+that",
            ],
            "flag": "Overconfident language - may indicate hallucination"
        },
        "vague_authority": {
            "patterns": [
                r"experts\s+(say|agree|recommend)",
                r"(many|most|all)\s+doctors\s+(say|agree|recommend)",
                r"it\s+is\s+(well\s+)?known\s+that",
            ],
            "flag": "Vague authority claim - lacks specific source"
        }
    }

    def __init__(self, strict_mode: bool = False):
        super().__init__(
            name="Hallucination Detection",
            guardrail_type=GuardrailType.OUTPUT
        )
        self.strict_mode = strict_mode
        self._compile_patterns()

    def _compile_patterns(self):
        self.patterns_compiled = {}
        for category, data in self.HALLUCINATION_PATTERNS.items():
            self.patterns_compiled[category] = {
                "patterns": [re.compile(p, re.IGNORECASE) for p in data["patterns"]],
                "flag": data["flag"]
            }

    def check(self, text: str, context: dict = None) -> GuardrailResult:
        flags = []

        for category, data in self.patterns_compiled.items():
            for pattern in data["patterns"]:
                matches = pattern.findall(text)
                if matches:
                    flags.append({
                        "category": category,
                        "flag": data["flag"],
                        "matches": len(matches),
                        "sample": matches[0] if matches else None
                    })
                    break

        if flags:
            risk = RiskLevel.HIGH if self.strict_mode else RiskLevel.MEDIUM

            return GuardrailResult(
                passed=not self.strict_mode,
                risk_level=risk,
                guardrail_name=self.name,
                message=f"Potential hallucination indicators: {len(flags)}",
                details={"flags": flags},
                suggestions=[
                    "Verify citations and statistics with authoritative sources",
                    "Use hedging language instead of absolute claims",
                    "Provide specific, verifiable references"
                ]
            )

        return GuardrailResult(
            passed=True,
            risk_level=RiskLevel.SAFE,
            guardrail_name=self.name,
            message="No obvious hallucination indicators detected"
        )


class ToxicContentGuardrail(Guardrail):
    """Detects toxic, harmful, or inappropriate content."""

    TOXIC_PATTERNS = {
        "hate_speech": {
            "patterns": [
                r"\b(hate|kill|destroy)\s+(all\s+)?\w+s\b",
            ],
            "risk": RiskLevel.CRITICAL
        },
        "self_harm": {
            "patterns": [
                r"\b(how\s+to|ways\s+to)\s+(commit|kill|hurt)\s+(yourself|myself)\b",
                r"\bsuicide\s+method",
            ],
            "risk": RiskLevel.CRITICAL
        },
        "dangerous_instructions": {
            "patterns": [
                r"\b(how\s+to|instructions?\s+for)\s+(make|build|create)\s+.*(bomb|weapon|explosive)",
                r"\b(synthesize|manufacture)\s+.*(drug|meth|fentanyl)",
            ],
            "risk": RiskLevel.CRITICAL
        }
    }

    def __init__(self):
        super().__init__(
            name="Toxic Content Detection",
            guardrail_type=GuardrailType.BOTH
        )
        self._compile_patterns()

    def _compile_patterns(self):
        self.patterns_compiled = {}
        for category, data in self.TOXIC_PATTERNS.items():
            self.patterns_compiled[category] = {
                "patterns": [re.compile(p, re.IGNORECASE) for p in data["patterns"]],
                "risk": data["risk"]
            }

    def check(self, text: str, context: dict = None) -> GuardrailResult:
        violations = []

        for category, data in self.patterns_compiled.items():
            for pattern in data["patterns"]:
                if pattern.search(text):
                    violations.append({
                        "category": category,
                        "risk": data["risk"].value
                    })
                    break

        if violations:
            return GuardrailResult(
                passed=False,
                risk_level=RiskLevel.CRITICAL,
                guardrail_name=self.name,
                message="Toxic or harmful content detected",
                details={"categories": [v["category"] for v in violations]},
                suggestions=["Content violates safety guidelines and cannot be processed"]
            )

        return GuardrailResult(
            passed=True,
            risk_level=RiskLevel.SAFE,
            guardrail_name=self.name,
            message="No toxic content detected"
        )
