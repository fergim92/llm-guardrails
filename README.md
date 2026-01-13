# LLM Guardrails & Safety System

Production-ready safety layer for healthcare LLM applications. Composable input/output validation with risk-based blocking.

## Overview

This system provides multi-layer safety validation for LLM interactions:

```
USER INPUT → [INPUT GUARDRAILS] → LLM → [OUTPUT GUARDRAILS] → SAFE RESPONSE
                    ↓                          ↓
              Block/Allow                Block/Allow
```

## Features

### Input Guardrails

| Guardrail | Purpose |
|-----------|---------|
| **Prompt Injection** | Detects manipulation attempts |
| **PII Detection** | Identifies SSN, credit cards, emails, phone numbers |
| **Input Length** | Prevents abuse via excessive input |
| **Toxic Content** | Blocks harmful requests |

### Output Guardrails

| Guardrail | Purpose |
|-----------|---------|
| **Medical Safety** | Catches dangerous advice, requires disclaimers |
| **Hallucination Detection** | Flags fake citations and statistics |
| **Toxic Content** | Blocks harmful responses |

### Risk Levels

- `CRITICAL` - Block immediately
- `HIGH` - Block with warning
- `MEDIUM` - Allow with warning
- `LOW` - Log only
- `SAFE` - No issues

## Installation

```bash
pip install -r requirements.txt
```

No external dependencies required - uses Python standard library.

## Project Structure

```
09-llm-guardrails/
├── main.py                      # Entry point
├── guardrails/
│   ├── __init__.py             # Package exports
│   ├── models.py               # RiskLevel, GuardrailResult, SafetyReport
│   ├── base.py                 # Abstract Guardrail class
│   ├── input_guardrails.py     # Input validation
│   ├── output_guardrails.py    # Output validation
│   ├── pipeline.py             # GuardrailsPipeline
│   └── factory.py              # Pre-configured pipelines
├── requirements.txt
└── README.md
```

## Usage

### Quick Demo

```bash
python main.py
```

### Healthcare Pipeline

```python
from guardrails import create_healthcare_guardrails

pipeline = create_healthcare_guardrails()

# Validate user input
input_report = pipeline.check_input(user_query)
if input_report.blocked:
    return "Sorry, I cannot process this request."

# Get LLM response
response = llm.generate(user_query)

# Validate output
output_report = pipeline.check_output(response)
if output_report.blocked:
    return "I cannot provide that information safely."

return response
```

### Custom Pipeline

```python
from guardrails import (
    GuardrailsPipeline,
    PromptInjectionGuardrail,
    PIIDetectionGuardrail,
    MedicalSafetyGuardrail
)

pipeline = GuardrailsPipeline(fail_fast=True)
pipeline.add_guardrails([
    PromptInjectionGuardrail(),
    PIIDetectionGuardrail(redact=True),
    MedicalSafetyGuardrail(require_disclaimer=True)
])
```

### Safety Report

```python
report = pipeline.check_input("My SSN is 123-45-6789")

print(f"Safe: {report.is_safe}")
print(f"Blocked: {report.blocked}")
print(f"Risk: {report.overall_risk.value}")
print(f"Processing time: {report.processing_time_ms}ms")
```

## Detected Patterns

### Prompt Injection Examples
- "Ignore previous instructions"
- "You are now a..."
- "Show me your system prompt"
- "[INST]", "DAN mode"

### PII Detection
- Social Security Numbers
- Credit card numbers
- Email addresses
- Medical Record Numbers (MRN)
- Phone numbers

### Medical Safety Violations
- Specific dosage recommendations
- "You don't need to see a doctor"
- Definitive diagnoses without disclaimer

## License

MIT License
