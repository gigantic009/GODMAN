"""Canonical hash-chain primitives for defensive audit events.

This module provides integrity evidence for an ordered event export. It is not
an authenticated, durable, or tamper-proof storage system by itself.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any


GENESIS = "0" * 64


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def append_event(events: list[dict[str, Any]], payload: dict[str, Any]) -> dict[str, Any]:
    """Append a detached event with sequence, predecessor, and SHA-256 digest."""
    if not isinstance(events, list) or not isinstance(payload, dict):
        raise TypeError("events must be a list and payload must be a dictionary")
    if any(not isinstance(key, str) for key in payload):
        raise ValueError("event payload keys must be strings")
    # Validate JSON compatibility before changing caller state.
    clean_payload = json.loads(_canonical(payload).decode("utf-8"))
    previous = events[-1].get("digest", GENESIS) if events else GENESIS
    if not isinstance(previous, str) or len(previous) != 64:
        raise ValueError("previous event digest is malformed")
    body = {"sequence": len(events) + 1, "previous": previous, "payload": clean_payload}
    digest = hashlib.sha256(_canonical(body)).hexdigest()
    event = {**body, "digest": digest}
    events.append(event)
    return json.loads(_canonical(event).decode("utf-8"))


def verify_chain(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify sequence, predecessor links, and digests; return first failure."""
    if not isinstance(events, list):
        return {"valid": False, "checked": 0, "error": "events must be a list"}
    previous = GENESIS
    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            return {"valid": False, "checked": index - 1, "error": f"event {index} is not an object"}
        body = {key: event.get(key) for key in ("sequence", "previous", "payload")}
        if body["sequence"] != index:
            return {"valid": False, "checked": index - 1, "error": f"event {index} sequence mismatch"}
        if body["previous"] != previous:
            return {"valid": False, "checked": index - 1, "error": f"event {index} predecessor mismatch"}
        try:
            expected = hashlib.sha256(_canonical(body)).hexdigest()
        except (TypeError, ValueError):
            return {"valid": False, "checked": index - 1, "error": f"event {index} payload is not canonical JSON"}
        if event.get("digest") != expected:
            return {"valid": False, "checked": index - 1, "error": f"event {index} digest mismatch"}
        previous = expected
    return {"valid": True, "checked": len(events), "head": previous}
