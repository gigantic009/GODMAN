"""Small, dependency-free sensor freshness assessment primitives.

This module assesses supplied collection metadata only. It does not collect
Windows telemetry, verify Defender health, or prove that a sensor is trustworthy.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Iterable


class SensorState(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    STALE = "stale"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class SensorObservation:
    """Metadata reported by a collector; timestamps must be timezone-aware UTC."""

    source: str
    enabled: bool
    last_success: datetime | None
    collection_ok: bool | None = None


@dataclass(frozen=True)
class SensorAssessment:
    source: str
    state: SensorState
    age_seconds: int | None
    reason: str


@dataclass(frozen=True)
class CoverageAssessment:
    state: SensorState
    sensors: tuple[SensorAssessment, ...]
    assessed_at: datetime


def _utc(value: datetime, field: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware")
    return value.astimezone(timezone.utc)


def assess_sensor(
    observation: SensorObservation,
    *,
    now: datetime,
    stale_after: timedelta = timedelta(hours=24),
) -> SensorAssessment:
    """Assess freshness and collector-reported outcome; never infer health from silence."""
    current = _utc(now, "now")
    if not observation.source or not isinstance(observation.source, str):
        raise ValueError("source must be non-empty text")
    if stale_after <= timedelta(0):
        raise ValueError("stale_after must be positive")
    if not observation.enabled:
        return SensorAssessment(observation.source, SensorState.DEGRADED, None,
                               "source_disabled")
    if observation.last_success is None:
        state = SensorState.DEGRADED if observation.collection_ok is False else SensorState.UNKNOWN
        reason = "collection_failed_without_success" if state is SensorState.DEGRADED else "no_success_timestamp"
        return SensorAssessment(observation.source, state, None, reason)
    last = _utc(observation.last_success, "last_success")
    if last > current:
        return SensorAssessment(observation.source, SensorState.UNKNOWN, None,
                               "success_timestamp_in_future")
    age = int((current - last).total_seconds())
    if observation.collection_ok is False:
        return SensorAssessment(observation.source, SensorState.DEGRADED, age,
                               "latest_collection_failed")
    if age > stale_after.total_seconds():
        return SensorAssessment(observation.source, SensorState.STALE, age,
                               "last_success_exceeds_freshness_window")
    return SensorAssessment(observation.source, SensorState.HEALTHY, age,
                           "recent_success_reported")


def assess_coverage(
    observations: Iterable[SensorObservation],
    *,
    now: datetime,
    stale_after: timedelta = timedelta(hours=24),
) -> CoverageAssessment:
    """Aggregate conservatively: unknown/degraded/stale coverage is not healthy."""
    current = _utc(now, "now")
    results = tuple(assess_sensor(item, now=current, stale_after=stale_after)
                    for item in observations)
    if not results:
        overall = SensorState.UNKNOWN
    elif any(item.state is SensorState.DEGRADED for item in results):
        overall = SensorState.DEGRADED
    elif any(item.state is SensorState.STALE for item in results):
        overall = SensorState.STALE
    elif any(item.state is SensorState.UNKNOWN for item in results):
        overall = SensorState.UNKNOWN
    else:
        overall = SensorState.HEALTHY
    return CoverageAssessment(overall, results, current)
