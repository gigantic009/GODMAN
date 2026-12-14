"""Bounded offline CLI for unified investigation of analyst-supplied JSON.

Input schema: {"events": [...], "observations": [...]}. No collection,
network access, scanning, evidence authentication, or remediation occurs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

from .evidence_triage import Evidence
from .investigation_pipeline import run_offline_investigation

MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_RECORDS = 10_000
MAX_JSON_DEPTH = 64
MAX_STRING_CHARS = 65_536
EVENT_FIELDS = {"timestamp", "host", "category", "source", "event_id"}
EVIDENCE_FIELDS = {
    "finding_type", "asset", "observation", "evidence_ref", "severity",
    "confidence", "exposure", "remediation", "verified",
}


def _check_json_depth(raw: str) -> None:
    """Bound nesting before the stdlib decoder builds recursive objects."""
    depth = 0
    in_string = False
    escaped = False
    for char in raw:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting limit exceeded")
        elif char in "]}":
            depth -= 1


def _validate_string_sizes(value) -> None:
    """Reject oversized keys/strings throughout parsed JSON, including nested values."""
    if isinstance(value, str):
        if len(value) > MAX_STRING_CHARS:
            raise ValueError("JSON string limit exceeded")
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_string_sizes(key)
            _validate_string_sizes(item)
    elif isinstance(value, list):
        for item in value:
            _validate_string_sizes(item)


def _reject_duplicate_keys(pairs):
    """Reject ambiguous JSON objects instead of silently keeping the last value."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_nonstandard_constant(value: str):
    """Reject NaN and Infinity, which are not valid JSON numbers."""
    raise ValueError("non-standard JSON numeric constant")


def _error(code: str, message: str) -> int:
    print(json.dumps({"error": code, "message": message}), file=sys.stderr)
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline investigation of caller-supplied events and evidence JSON."
    )
    parser.add_argument("input", help="Local JSON file with events and observations arrays.")
    parser.add_argument("--window-seconds", type=int, default=900)
    args = parser.parse_args()

    if args.window_seconds <= 0 or args.window_seconds > 86_400:
        return _error("invalid_window", "window-seconds must be between 1 and 86400.")

    path = Path(args.input)
    try:
        if not path.is_file():
            return _error("invalid_input_file", "Input must be a regular local file.")
        with path.open("rb") as stream:
            raw_bytes = stream.read(MAX_INPUT_BYTES + 1)
        if len(raw_bytes) > MAX_INPUT_BYTES:
            return _error("input_too_large", f"Input exceeds {MAX_INPUT_BYTES} bytes.")
        decoded = raw_bytes.decode("utf-8")
        _check_json_depth(decoded)
        payload = json.loads(
            decoded,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant
        )
        _validate_string_sizes(payload)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError):
        return _error("input_read_error", "Input is unreadable or contains invalid/ambiguous JSON.")

    if not isinstance(payload, dict) or set(payload) != {"events", "observations"}:
        return _error("invalid_schema", "Input must contain exactly events and observations arrays.")
    events, observations = payload["events"], payload["observations"]
    if not isinstance(events, list) or not isinstance(observations, list):
        return _error("invalid_schema", "events and observations must be arrays.")
    if len(events) > MAX_RECORDS or len(observations) > MAX_RECORDS:
        return _error("input_too_large", f"Each array is limited to {MAX_RECORDS} records.")

    for index, event in enumerate(events):
        if not isinstance(event, dict) or set(event) - EVENT_FIELDS:
            return _error("invalid_schema", f"Event {index} must be an object with supported fields only.")
        if any(not isinstance(value, str) for value in event.values()):
            return _error("invalid_schema", f"Event {index} fields must be strings.")
        # Correlation skips records with missing identity/time fields or invalid
        # timestamps. Reject them here so the analyst sees deterministic errors.
        for required in ("timestamp", "host", "category"):
            if not isinstance(event.get(required), str) or not event[required].strip():
                return _error("invalid_schema", f"Event {index} requires non-empty {required}.")
        timestamp = event["timestamp"].strip()
        if len(timestamp) > 64:
            return _error("invalid_schema", f"Event {index} timestamp exceeds 64 characters.")
        try:
            normalized_timestamp = (
                timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
            )
            parsed_timestamp = datetime.fromisoformat(normalized_timestamp)
            if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
                return _error("invalid_schema", f"Event {index} timestamp must include a timezone.")
        except ValueError:
            return _error("invalid_schema", f"Event {index} timestamp must be ISO 8601 with a timezone.")
        for field, limit in (("host", 160), ("category", 80), ("source", 80), ("event_id", 120)):
            if len(event.get(field, "")) > limit:
                return _error("invalid_schema", f"Event {index} {field} exceeds {limit} characters.")

    evidence_records = []
    for index, item in enumerate(observations):
        if not isinstance(item, dict) or set(item) - EVIDENCE_FIELDS:
            return _error("invalid_schema", f"Observation {index} must be an object with supported fields only.")
        try:
            evidence_records.append(Evidence(**item))
        except TypeError:
            return _error("invalid_schema", f"Observation {index} has missing or invalid fields.")

    try:
        report = run_offline_investigation(
            events, evidence_records, window_seconds=args.window_seconds
        )
        # Bind the report to the exact analyst-supplied bytes. This is
        # reproducibility metadata, not a signature or source-authentication claim.
        report["input_provenance"] = {
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "byte_length": len(raw_bytes),
            "trust": "caller_supplied_unverified_bytes",
        }
    except Exception:
        # Fail closed on ordinary processing failures without exposing internal
        # exception text, paths, or untrusted field values. SystemExit,
        # KeyboardInterrupt, and other BaseException signals remain untouched.
        return _error("investigation_error", "Investigation input could not be processed safely.")
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return 0 if report["triage"]["rejected_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
