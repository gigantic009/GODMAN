"""Assess defensive telemetry freshness and quality without treating silence as safety."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable, Any
import unicodedata

MAX_SOURCES = 1000
MAX_SOURCE_ID_LENGTH = 160


def _utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    # Date-only values do not establish event time or telemetry freshness.
    if "T" not in normalized and " " not in normalized:
        return None
    try:
        parsed = datetime.fromisoformat(normalized.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def assess_telemetry_health(
    sources: Iterable[dict[str, Any]], now: str
) -> dict[str, Any]:
    """Return per-source visibility state; this is health, not a threat verdict.

    Each source record requires source_id and max_age_seconds. last_event_at may
    be omitted (no observation); collection_error and schema_valid are optional.
    Caller-provided values are not authenticated and no collection is performed.
    """
    current = _utc(now)
    if current is None:
        raise ValueError("now must be a valid ISO-8601 timestamp")
    results = []
    for count, source in enumerate(sources, 1):
        if count > MAX_SOURCES:
            raise ValueError(f"sources exceeds safety limit ({MAX_SOURCES})")
        if not isinstance(source, dict):
            results.append({"source_id": None, "status": "unknown", "reason": "invalid source record"})
            continue
        source_id = source.get("source_id")
        age_limit = source.get("max_age_seconds")
        if (isinstance(age_limit, bool) or not isinstance(age_limit, int)
                or age_limit < 1 or age_limit > 31_536_000):
            raise ValueError("max_age_seconds must be an integer between 1 and 31536000")
        if ( (not isinstance(source_id, str)) or not source_id.strip()
                or len(source_id.strip()) > MAX_SOURCE_ID_LENGTH
                or any(ord(char) < 32 or ord(char) == 127
                       or unicodedata.category(char) in {"Cf", "Zl", "Zp"}
                       for char in source_id)):
            # Do not echo attacker-controlled or potentially sensitive invalid IDs.
            results.append({"source_id": None, "status": "unknown",
                            "reason": "invalid source identity"})
            continue
        source_id = source_id.strip()
        collection_error = source.get("collection_error", False)
        schema_valid = source.get("schema_valid", True)
        if (not isinstance(collection_error, (bool, str))
                or not isinstance(schema_valid, bool)):
            results.append({"source_id": source_id, "status": "unknown",
                            "reason": "invalid telemetry health metadata"})
            continue
        if collection_error:
            status, reason = "degraded", "collector reports an error"
        elif schema_valid is False:
            status, reason = "degraded", "source schema validation failed"
        elif "last_event_at" not in source or source.get("last_event_at") is None:
            status, reason = "missing", "no observed event timestamp; visibility is unproven"
        else:
            observed = _utc(source.get("last_event_at"))
            if observed is None or observed > current:
                status, reason = "unknown", "event timestamp is invalid or in the future"
            else:
                age = (current - observed).total_seconds()
                if age > age_limit:
                    status, reason = "stale", "last observation exceeds configured freshness limit"
                else:
                    status, reason = "healthy", "observation is within configured freshness limit"
        results.append({"source_id": source_id, "status": status, "reason": reason})
    counts = {name: sum(item["status"] == name for item in results)
              for name in ("healthy", "stale", "missing", "degraded", "unknown")}
    # Empty inventory is unknown coverage, never a healthy state.
    visibility_status = (
        "unknown" if not results else
        "healthy_metadata" if counts["healthy"] == len(results) else
        "visibility_limited"
    )
    return {
        "report_type": "telemetry_health",
        "visibility_status": visibility_status,
        "source_count": len(results),
        "counts": counts,
        "sources": results,
        "scope_note": "Caller-supplied source metadata only; no telemetry was collected or authenticated. Missing or unhealthy visibility must not be interpreted as a clean security assessment.",
    }
