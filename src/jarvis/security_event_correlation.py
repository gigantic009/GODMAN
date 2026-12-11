"""Deterministic, explainable correlation for defensive security event records."""
from __future__ import annotations

from datetime import datetime, timezone
import re
import unicodedata
from typing import Any, Iterable

MAX_EVENTS = 10_000
MAX_HOST_LENGTH = 160
MAX_CATEGORY_LENGTH = 80
MAX_SOURCE_LENGTH = 80
MAX_EVENT_ID_LENGTH = 120
MAX_TIMESTAMP_LENGTH = 64
_TIMESTAMP_WITH_TIME = re.compile(r"^\\d{4}-\\d{2}-\\d{2}[Tt ]\\d{2}:\\d{2}(?::\\d{2}(?:[.,]\\d{1,6})?)?(?:Z|z|[+-]\\d{2}:?\\d{2})?$")


def _has_forbidden_controls(value: str) -> bool:
    return any(unicodedata.category(char) in {"Cc", "Cf"} for char in value)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value or len(value) > MAX_TIMESTAMP_LENGTH:
        return None
    if _has_forbidden_controls(value) or not _TIMESTAMP_WITH_TIME.fullmatch(value):
        return None
    try:
        normalized = value[:-1] + "+00:00" if value[-1:] in {"Z", "z"} else value
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def correlate_events(events: Iterable[dict[str, Any]], window_seconds: int = 900) -> list[dict[str, Any]]:
    """Return bounded, non-overlapping same-host clusters; never a threat verdict.

    Invalid identities are excluded, not coerced or truncated. The system-level
    ingestion layer should preserve rejected originals in a quarantine with
    provenance; this helper intentionally emits only validated analysis records.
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
        source_value = event.get("source", "unspecified")
        event_id_value = event.get("event_id", "")
        if (timestamp is None or not isinstance(category_value, str)
                or not isinstance(host_value, str)
                or not isinstance(source_value, str)
                or not isinstance(event_id_value, str)):
            continue
        if (not host_value.strip() or not category_value.strip()
                or len(host_value) > MAX_HOST_LENGTH
                or len(category_value) > MAX_CATEGORY_LENGTH
                or len(source_value) > MAX_SOURCE_LENGTH
                or len(event_id_value) > MAX_EVENT_ID_LENGTH):
            continue
        if any(_has_forbidden_controls(value) for value in
               (host_value, category_value, source_value, event_id_value)):
            continue

        host = host_value.strip()
        category = category_value.strip().lower()
        source = source_value.strip() or "unspecified"
        event_id = event_id_value.strip()
        if len(source) > MAX_SOURCE_LENGTH or len(event_id) > MAX_EVENT_ID_LENGTH:
            continue

        record = {
            "timestamp": timestamp.isoformat(),
            "category": category,
            "host": host,
            "source": source,
            "event_id": event_id,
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
                # Retain the last event as the next anchor to avoid quadratic
                # rescanning of dense benign same-category windows.
                index = max(index + 1, end - 1)

    clusters.sort(key=lambda item: (item["start"], item["host"], item["end"]))
    return clusters
