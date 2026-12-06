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
    """Return bounded, non-overlapping same-host clusters; never a threat verdict.

    Events without a stable host identity are deliberately excluded: correlating
    them under a shared 'unknown' value would manufacture an association.
    """
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int):
        raise ValueError("window_seconds must be an integer")
    if not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400 seconds")

    by_host: dict[str, list[tuple[datetime, dict[str, str]]]] = {}
    for count, event in enumerate(events, start=1):
        if count > MAX_EVENTS:
            raise ValueError(f"events exceeds safety limit ({MAX_EVENTS})")
        if not isinstance(event, dict):
            continue
        timestamp = _parse_time(event.get("timestamp"))
        category = event.get("category")
        host_value = event.get("host")
        if timestamp is None or not isinstance(category, str) or not category.strip():
            continue
        if not isinstance(host_value, str) or not host_value.strip():
            continue

        host = host_value.strip()[:160]
        source = event.get("source", "unspecified")
        event_id = event.get("event_id", "")
        record = {
            "timestamp": timestamp.isoformat(),
            "category": category.strip().lower()[:80],
            "host": host,
            "source": source[:80] if isinstance(source, str) else "unspecified",
            "event_id": event_id[:120] if isinstance(event_id, str) else "",
        }
        by_host.setdefault(host, []).append((timestamp, record))

    clusters = []
    for host, records in by_host.items():
        records.sort(key=lambda item: (item[0], item[1]["event_id"], item[1]["category"]))
        index = 0
        while index < len(records):
            start = records[index][0]
            end = index
            while end < len(records) and (records[end][0] - start).total_seconds() <= window_seconds:
                end += 1
            group = [record for _, record in records[index:end]]
            categories = sorted({record["category"] for record in group})
            if len(categories) >= 2:
                score = min(35, 15 + 10 * (len(categories) - 2) + min(10, len(group)))
                clusters.append({
                    "host": host,
                    "start": group[0]["timestamp"],
                    "end": group[-1]["timestamp"],
                    "event_count": len(group),
                    "categories": categories,
                    "risk_score": score,
                    "confidence": min(90, score + 10),
                    "confidence_kind": "heuristic",
                    "rationale": [
                        f"{len(categories)} distinct event categories observed",
                        f"{len(group)} events on the same host within {window_seconds}s",
                        "Triage lead only; validate evidence before response",
                    ],
                    "evidence": group,
                })
                index = end
            else:
                index += 1

    clusters.sort(key=lambda item: (item["start"], item["host"], item["end"]))
    return clusters
