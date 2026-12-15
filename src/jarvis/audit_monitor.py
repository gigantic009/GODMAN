"""Bounded, deterministic triage of GODMAN audit records.

This is a signal generator, not an intrusion verdict. It consumes already-collected
records and never executes tools, reads arbitrary files, or sends telemetry.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable


_ALLOWED_RISKS = {"read", "write", "external", "system"}
_ALLOWED_OUTCOMES = {"success", "denied", "error"}


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise ValueError("timestamp must be a bounded ISO-8601 string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def analyze_audit_events(
    events: Iterable[dict[str, Any]],
    *,
    window_seconds: int = 300,
    denial_threshold: int = 5,
    error_threshold: int = 5,
    high_risk_threshold: int = 10,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return bounded aggregate alerts from recent audit events.

    Invalid records are counted and excluded. Output intentionally omits event
    details and arguments to avoid copying secrets into analyst alerts.
    """
    if not isinstance(window_seconds, int) or not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be an integer in 1..86400")
    for name, value in (("denial_threshold", denial_threshold),
                        ("error_threshold", error_threshold),
                        ("high_risk_threshold", high_risk_threshold)):
        if not isinstance(value, int) or not 1 <= value <= 100000:
            raise ValueError(f"{name} must be an integer in 1..100000")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise ValueError("now must include a timezone")
    cutoff = current.astimezone(timezone.utc) - timedelta(seconds=window_seconds)

    valid: list[tuple[datetime, str, str, str]] = []
    invalid = 0
    for event in events:
        if not isinstance(event, dict):
            invalid += 1
            continue
        try:
            timestamp = _parse_timestamp(event.get("created_at"))
            tool = event.get("tool_name")
            risk = event.get("risk")
            outcome = event.get("outcome")
            if (not isinstance(tool, str) or not tool or len(tool) > 128
                    or risk not in _ALLOWED_RISKS
                    or outcome not in _ALLOWED_OUTCOMES):
                raise ValueError("invalid audit fields")
            if timestamp <= current.astimezone(timezone.utc) and timestamp >= cutoff:
                valid.append((timestamp, tool, risk, outcome))
        except (ValueError, TypeError, OverflowError):
            invalid += 1

    denied = Counter(tool for _, tool, _, outcome in valid if outcome == "denied")
    errors = Counter(tool for _, tool, _, outcome in valid if outcome == "error")
    high_risk = sum(1 for _, _, risk, _ in valid if risk in {"write", "external", "system"})
    alerts = []
    for tool, count in sorted(denied.items()):
        if count >= denial_threshold:
            alerts.append({"kind": "repeated_denials", "tool": tool, "count": count})
    for tool, count in sorted(errors.items()):
        if count >= error_threshold:
            alerts.append({"kind": "repeated_errors", "tool": tool, "count": count})
    if high_risk >= high_risk_threshold:
        alerts.append({"kind": "high_risk_activity", "count": high_risk})

    return {
        "window_seconds": window_seconds,
        "valid_events": len(valid),
        "invalid_events": invalid,
        "alerts": alerts,
        "interpretation": "Heuristic signals only; investigate in context. No compromise verdict.",
    }
