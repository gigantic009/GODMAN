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
    """Return non-overlapping same-host evidence clusters, not a threat verdict.

    Events without a usable host identity are excluded rather than grouped under a
    shared placeholder, which could create misleading cross-device correlations.
    """
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or not 1 <= window_seconds <= 86400:
        raise ValueError("window_seconds must be an integer between 1 and 86400 seconds")
    hosts: dict[str, list[tuple[datetime, dict[str, str]]]] = {}
    for count, event in enumerate(events, 1):
        if count > MAX_EVENTS:
            raise ValueError(f"events exceeds safety limit ({MAX_EVENTS})")
        if not isinstance(event, dict):
            continue
        ts, category = _parse_time(event.get("timestamp")), event.get("category")
        host_value = event.get("host")
        if ts is None or not isinstance(category, str) or not category.strip():
            continue
        if not isinstance(host_value, str) or not host_value.strip():
            continue
        host = host_value.strip()[:160]
        source, eid = event.get("source", "unspecified"), event.get("event_id", "")
        source = source[:80] if isinstance(source, str) else "unspecified"
        eid = eid[:120] if isinstance(eid, str) else ""
        rec = {"timestamp": ts.isoformat(), "category": category.strip().lower()[:80],
               "host": host, "source": source, "event_id": eid}
        hosts.setdefault(host, []).append((ts, rec))
    output = []
    for host, items in hosts.items():
        items.sort(key=lambda x: (x[0], x[1]["event_id"]))
        i = 0
        while i < len(items):
            start = items[i][0]
            j = i
            while j < len(items) and (items[j][0] - start).total_seconds() <= window_seconds:
                j += 1
            group = [r for _, r in items[i:j]]
            cats = sorted({r["category"] for r in group})
            if len(cats) >= 2:
                score = min(35, 15 + 10 * (len(cats) - 2) + min(10, len(group)))
                output.append({
                    "host": host, "start": group[0]["timestamp"], "end": group[-1]["timestamp"],
                    "event_count": len(group), "categories": cats, "risk_score": score,
                    "confidence": min(90, score + 10), "confidence_kind": "heuristic",
                    "rationale": [f"{len(cats)} distinct event categories observed",
                                 f"{len(group)} events on the same host within {window_seconds}s",
                                 "Triage lead only; validate evidence before response"],
                    "evidence": group,
                })
            i = j
    output.sort(key=lambda c: (c["start"], c["host"]))
    return output
