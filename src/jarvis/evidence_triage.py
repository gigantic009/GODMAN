"""Evidence-based defensive finding triage.

Consumes analyst-supplied observations only. It does not scan hosts, inspect files,
or infer that a vulnerability exists without evidence supplied by the caller.
"""
from __future__ import annotations

import unicodedata
from dataclasses import asdict, dataclass
from typing import Iterable


@dataclass(frozen=True)
class Evidence:
    finding_type: str
    asset: str
    observation: str
    evidence_ref: str
    severity: str = "medium"
    confidence: str = "medium"
    exposure: str = "unknown"
    remediation: str = ""
    # This is an analyst/caller assertion; this module does not authenticate it.
    verified: bool = False


_SEVERITY = {"critical": 40, "high": 30, "medium": 20, "low": 10, "info": 0}
_CONFIDENCE = {"high": 1.0, "medium": 0.65, "low": 0.35}
_EXPOSURE = {"internet": 1.25, "internal": 1.0, "local": 0.75, "unknown": 1.0}
_MAX_REPORT_RECORDS = 10_000


def _has_unicode_format_controls(value: str) -> bool:
    """Detect invisible Unicode formatting and line-separator characters in identity keys."""
    return any(unicodedata.category(char) in {"Cf", "Zl", "Zp"} for char in value)


def validate_evidence(item: Evidence) -> list[str]:
    errors = []
    if not isinstance(item, Evidence):
        return ["item must be an Evidence record"]
    for field in ("finding_type", "asset", "observation", "evidence_ref"):
        value = getattr(item, field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{field} must be a non-empty string")
        elif len(value) > 4000:
            errors.append(f"{field} exceeds 4000 characters")
        elif field in ("finding_type", "asset", "evidence_ref") and _has_unicode_format_controls(value):
            errors.append(f"{field} must not contain invisible Unicode format controls")
    if not isinstance(item.severity, str) or item.severity not in _SEVERITY:
        errors.append("severity must be critical, high, medium, low, or info")
    if not isinstance(item.confidence, str) or item.confidence not in _CONFIDENCE:
        errors.append("confidence must be high, medium, or low")
    if not isinstance(item.exposure, str) or item.exposure not in _EXPOSURE:
        errors.append("exposure must be internet, internal, local, or unknown")
    if not isinstance(item.verified, bool):
        errors.append("verified must be a boolean")
    if not isinstance(item.remediation, str) or len(item.remediation) > 4000:
        errors.append("remediation must be a string of at most 4000 characters")
    return errors


def triage_evidence(item: Evidence) -> dict:
    """Validate and prioritize one externally supplied evidence record."""
    errors = validate_evidence(item)
    if errors:
        return {"valid": False, "errors": errors, "finding": None}
    raw = _SEVERITY[item.severity] * _CONFIDENCE[item.confidence] * _EXPOSURE[item.exposure]
    score = round(min(100, raw))
    if item.severity == "info":
        priority = "informational"
    elif score >= 35:
        priority = "urgent"
    elif score >= 24:
        priority = "high"
    elif score >= 12:
        priority = "moderate"
    else:
        priority = "low"
    return {
        "valid": True,
        "errors": [],
        "finding": {
            **asdict(item),
            "priority": priority,
            "risk_score": score,
            "evidence_status": (
                "caller-marked verified observation" if item.verified
                else "unverified observation"
            ),
            "limitations": (
                "The verified flag is supplied by the caller and is not authenticated "
                "by this module. Score is a triage aid, not a CVSS calculation or proof "
                "of exploitability. Confirm asset context, impact and evidence independently."
            ),
        },
    }


def build_report(items: Iterable[Evidence]) -> dict:
    """Create a deterministic JSON-friendly triage report from supplied evidence."""
    results = []
    for count, item in enumerate(items, start=1):
        if count > _MAX_REPORT_RECORDS:
            raise ValueError(f"report exceeds safety limit ({_MAX_REPORT_RECORDS} evidence records)")
        results.append(triage_evidence(item))
    valid = [result["finding"] for result in results if result["valid"]]
    valid.sort(key=lambda finding: (-finding["risk_score"], finding["asset"], finding["finding_type"]))
    return {
        "report_type": "evidence_triage",
        "input_count": len(results),
        "valid_count": len(valid),
        "rejected_count": len(results) - len(valid),
        "findings": valid,
        "validation_errors": [result["errors"] for result in results if not result["valid"]],
        "scope_note": (
            "Only caller-supplied observations were analyzed. No network, endpoint, "
            "repository, or live target was scanned. The caller's verification labels "
            "are not independently authenticated."
        ),
    }
