"""Offline CLI for triaging analyst-supplied JSON evidence.

Reads a bounded local JSON file; performs no collection, scanning or network access.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evidence_triage import Evidence, build_report

_MAX_INPUT_BYTES = 5 * 1024 * 1024
_ALLOWED_FIELDS = {
    "finding_type", "asset", "observation", "evidence_ref", "severity",
    "confidence", "exposure", "remediation", "verified",
}


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON keys instead of silently accepting the last value."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON contains a duplicate object key.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    """Reject JavaScript-style NaN/Infinity tokens that are not standard JSON."""
    raise ValueError(f"JSON contains a non-standard numeric constant: {value}")


def _error(code: str, message: str) -> int:
    print(json.dumps({"error": code, "message": message}), file=sys.stderr)
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline triage of analyst-supplied evidence JSON."
    )
    parser.add_argument("input", help="Local JSON file containing an array of evidence records.")
    args = parser.parse_args()

    path = Path(args.input)
    try:
        if not path.is_file():
            return _error("invalid_input_file", "Input must be a regular local file.")
        # Read at most the configured cap plus one byte to avoid stat/read TOCTOU
        # and prevent a replaced or growing file from causing unbounded allocation.
        with path.open("rb") as stream:
            raw_bytes = stream.read(_MAX_INPUT_BYTES + 1)
        if len(raw_bytes) > _MAX_INPUT_BYTES:
            return _error("input_too_large", f"Input exceeds {_MAX_INPUT_BYTES} bytes.")
        raw = raw_bytes.decode("utf-8")
        payload = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        # Deeply nested JSON can exhaust the decoder's recursion limit. Duplicate
        # keys and non-standard constants are also rejected as malformed input.
        # Avoid exposing parser internals or attacker-controlled snippets in errors.
        return _error("input_read_error", f"Input is invalid UTF-8 JSON ({type(exc).__name__}).")

    if not isinstance(payload, list):
        return _error("invalid_schema", "Top-level JSON value must be an array.")
    if len(payload) > 10_000:
        return _error("input_too_large", "Input contains more than 10000 evidence records.")

    records = []
    for index, value in enumerate(payload):
        if not isinstance(value, dict):
            return _error("invalid_schema", f"Record {index} must be a JSON object.")
        unknown = set(value) - _ALLOWED_FIELDS
        if unknown:
            return _error("invalid_schema", f"Record {index} contains unsupported fields.")
        try:
            records.append(Evidence(**value))
        except TypeError:
            return _error("invalid_schema", f"Record {index} has missing or invalid fields.")

    try:
        report = build_report(records)
    except Exception:
        # Fail closed for unexpected report-building errors at this untrusted-input
        # boundary. Do not echo exception text or emit a partial report.
        return _error("triage_error", "Evidence could not be processed safely.")
    # ASCII-escaped JSON is portable to redirected Windows stdout using legacy
    # code pages; consumers still recover the original Unicode via json.loads.
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return 0 if report["rejected_count"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
