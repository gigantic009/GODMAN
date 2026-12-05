"""Deterministic, explainable correlation for defensive security event records."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

MAX_EVENTS = 10_000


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
    """Return non-overlapping same-host evidence clusters, not a threat verdict."""
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
        raise ValueError("window_seconds must be an integer")
    if not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400 seconds")

    valid = []
    for count, event in enumerate(events, start=1):
        if count > MAX_EVENTS:
            raise ValueError(f"events exceeds safety limit ({MAX_EVENTS})")
        if not isinstance(event, dict):
            continue
        timestamp = _parse_time(event.get("timestamp"))
        category = event.get("category")
        if timestamp is None or not isinstance(category, str) or not category.strip():
            continue
        host, source, event_id = event.get("host", "unknown"), event.get("source", "unspecified"), event.get("event_id", "")
        host = host if isinstance(host, str) and host.strip() else "unknown"
        source = source if isinstance(source, str) else "unspecified"
        event_id = event_id if isinstance(event_id, str) else ""
        record = {
            "timestamp": timestamp.isoformat(), "category": category.strip().lower()[:80],
            "host": host.strip()[:160], "source": source[:80], "event_id": event_id[:120],
        }
        valid.append((timestamp, record))
    valid.sort(key=lambda item: (item[0], item[1]["host"], item[1]["event_id"]))

    clusters, index = [], 0
    while index < len(valid):
        start, first = valid[index]
        group, next_index = [], index
        for position in range(index, len(valid)):
            moment, record = valid[position]
            if (moment - start).total_seconds() > window_seconds:
                break
            if record["host"] == first["host"]:
                group.append(record)
                next_index = position + 1
        categories = sorted({record["category"] for record in group})
        if len(categories) >= 2:
            score = min(35, 15 + 10 * (len(categories) - 2) + min(10, len(group)))
            clusters.append({
                "host": first["host"], "start": group[0]["timestamp"], "end": group[-1]["timestamp"],
                "event_count": len(group), "categories": categories, "risk_score": score,
                "confidence": min(90, score + 10), "confidence_kind": "heuristic",
                "rationale": [
                    f"{len(categories)} distinct event categories observed",
                    f"{len(group)} events on the same host within {window_seconds}s",
                    "Triage lead only; validate evidence before response",
                ],
                "evidence": group,
            })
            index = next_index
        else:
            index += 1
    return clusters
