"""Deterministic, explainable correlation for defensive security event records."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any, Iterable

def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None

def correlate_events(events: Iterable[dict[str, Any]], window_seconds: int = 900) -> list[dict[str, Any]]:
    """Create evidence-backed same-host clusters; heuristic output is not a verdict."""
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
        raise ValueError("window_seconds must be an integer")
    if not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400 seconds")
    valid = []
    for event in events:
        if not isinstance(event, dict):
            continue
        timestamp = _parse_time(event.get("timestamp"))
        category = event.get("category")
        if timestamp is None or not isinstance(category, str) or not category.strip():
            continue
        host = event.get("host", "unknown")
        if not isinstance(host, str) or not host.strip():
            host = "unknown"
        record = {"timestamp": timestamp.isoformat(), "category": category.strip().lower()[:80],
                  "host": host.strip()[:160], "source": str(event.get("source", "unspecified"))[:80],
                  "event_id": str(event.get("event_id", ""))[:120]}
        valid.append((timestamp, record))
    valid.sort(key=lambda item: item[0])
    clusters = []
    for index, (start, first) in enumerate(valid):
        group = [record for moment, record in valid[index:]
                 if record["host"] == first["host"] and (moment - start).total_seconds() <= window_seconds]
        categories = sorted({record["category"] for record in group})
        if len(categories) < 2:
            continue
        score = min(35, 15 + 10 * (len(categories) - 2) + min(10, len(group)))
        clusters.append({"host": first["host"], "start": group[0]["timestamp"], "end": group[-1]["timestamp"],
                         "event_count": len(group), "categories": categories, "risk_score": score,
                         "confidence": min(90, score + 10), "confidence_kind": "heuristic",
                         "rationale": [f"{len(categories)} distinct event categories observed",
                                       f"{len(group)} events on the same host within {window_seconds}s",
                                       "Triage lead only; validate evidence before response"],
                         "evidence": group})
        break
    return clusters
