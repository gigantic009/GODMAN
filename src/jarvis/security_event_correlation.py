"""Deterministic, explainable correlation for defensive security event records."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

MAX_EVENTS = 10_000
MAX_HOST_LENGTH = 160
MAX_CATEGORY_LENGTH = 80
MAX_SOURCE_LENGTH = 80
MAX_EVENT_ID_LENGTH = 120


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

    Events without stable bounded identity fields are deliberately excluded.
    Identity values are rejected when oversized, never truncated: truncation can
    merge distinct hosts/categories or make evidence identifiers collide.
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
        category_value = event.get("category")
        host_value = event.get("host")
        if timestamp is None or not isinstance(category_value, str) or not category_value.strip():
            continue
        if not isinstance(host_value, str) or not host_value.strip():
            continue

        host = host_value.strip()
        category = category_value.strip().lower()
        source = event.get("source", "unspecified")
        event_id = event.get("event_id", "")
        if len(host) > MAX_HOST_LENGTH or len(category) > MAX_CATEGORY_LENGTH:
            continue
        if isinstance(source, str) and len(source) > MAX_SOURCE_LENGTH:
            continue
        if isinstance(event_id, str) and len(event_id) > MAX_EVENT_ID_LENGTH:
            continue

        record = {
            "timestamp": timestamp.isoformat(),
            "category": category,
            "host": host,
            "source": source if isinstance(source, str) else "unspecified",
            "event_id": event_id if isinstance(event_id, str) else "",
        }
        by_host.setdefault(host, []).append((timestamp, record))

    clusters = []
    for host, records in by_host.items():
        records.sort(key=lambda item: (item[0], item[1]["event_id"], item[1]["category"]))
        index = 0
        end = 0
        category_counts: dict[str, int] = {}
        while index < len(records):
            start = records[index][0]
            # Maintain category counts for the current anchored window rather
            # than rebuilding a set from every overlapping window.
            while end < len(records) and (records[end][0] - start).total_seconds() <= window_seconds:
                category = records[end][1]["category"]
                category_counts[category] = category_counts.get(category, 0) + 1
                end += 1

            if len(category_counts) >= 2:
                group = [record for _, record in records[index:end]]
                categories = sorted(category_counts)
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
                end = index
                category_counts.clear()
            else:
                # Preserve the existing advancement rule, retaining the final
                # event of a single-category window as the next anchor.
                next_index = max(index + 1, end - 1)
                for _, record in records[index:next_index]:
                    category = record["category"]
                    remaining = category_counts[category] - 1
                    if remaining:
                        category_counts[category] = remaining
                    else:
                        del category_counts[category]
                index = next_index

    clusters.sort(key=lambda item: (item["start"], item["host"], item["end"]))
    return clusters
