"""Offline, bounded validation for analyst-provided CISA KEV snapshots.

This module performs no downloading, inventory discovery, or remediation.
A valid catalog is an intelligence input, not proof of local exposure.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import date, datetime
from typing import Any

MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024
MAX_ENTRIES = 50_000
MAX_STRING_LENGTH = 65_536
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
_CWE = re.compile(r"^CWE-[0-9]+$")
_RFC3339 = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)


class CatalogValidationError(ValueError):
    """Raised when an offline KEV snapshot fails bounded validation."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise CatalogValidationError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise CatalogValidationError("non-standard JSON numeric constant")


def _bounded_int(value: str) -> int:
    if len(value.lstrip("-")) > 20:
        raise CatalogValidationError("JSON integer exceeds numeric token limit")
    return int(value)


def _finite_float(value: str) -> float:
    if len(value) > 128:
        raise CatalogValidationError("JSON number exceeds numeric token limit")
    parsed = float(value)
    if not math.isfinite(parsed):
        raise CatalogValidationError("JSON number must be finite")
    return parsed


def _date_field(value: Any, field: str) -> date:
    if not isinstance(value, str):
        raise CatalogValidationError(f"{field} must be an ISO date string")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise CatalogValidationError(f"{field} must be an ISO date string") from exc
    if parsed.isoformat() != value:
        raise CatalogValidationError(f"{field} must use YYYY-MM-DD format")
    return parsed


def _date_time_field(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not _RFC3339.fullmatch(value):
        raise CatalogValidationError(f"{field} must use RFC 3339 date-time format")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    # Python datetime stores microseconds (six digits). RFC 3339 permits
    # greater fractional precision, so truncate only for parsing while keeping
    # the original catalog timestamp unchanged in returned metadata.
    # Python 3.10's fromisoformat can reject some fractional widths
    # (including four digits). Normalize to exactly six digits for parsing;
    # preserve the original source timestamp in returned metadata.
    normalized = re.sub(
        r"\\.([0-9]+)(?=(?:\\+00:00|[+-][0-9]{2}:[0-9]{2})$)",
        lambda match: "." + match.group(1)[:6].ljust(6, "0"),
        normalized,
    )
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise CatalogValidationError(f"{field} must use RFC 3339 date-time format") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CatalogValidationError(f"{field} must include a timezone offset")
    return parsed


def _bound_strings(value: Any) -> None:
    if isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            raise CatalogValidationError("catalog contains an oversized string")
        # JSON permits escaped UTF-16 surrogate code points in some parsers,
        # but these are not valid Unicode scalar values and can break later
        # logging, encoding, or downstream serialization.
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise CatalogValidationError("catalog contains an invalid Unicode surrogate")
    elif isinstance(value, dict):
        for key, item in value.items():
            _bound_strings(key)
            _bound_strings(item)
    elif isinstance(value, list):
        for item in value:
            _bound_strings(item)


def _check_json_depth(text: str, maximum: int = 64) -> None:
    """Reject excessive nesting before recursive JSON decoding."""
    depth = 0
    in_string = False
    escaped = False
    for char in text:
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
            if depth > maximum:
                raise CatalogValidationError("JSON nesting limit exceeded")
        elif char in "]}":
            depth -= 1


def validate_kev_snapshot(raw: bytes) -> dict[str, Any]:
    """Validate raw snapshot bytes and return catalog metadata plus SHA-256.

    Returns the parsed catalog only after all checks pass. Callers should write
    validated results to a new immutable snapshot and atomically promote it;
    this function itself does not mutate files or retain prior snapshots.
    """
    if not isinstance(raw, bytes):
        raise CatalogValidationError("snapshot must be bytes")
    if not raw or len(raw) > MAX_SNAPSHOT_BYTES:
        raise CatalogValidationError("snapshot is empty or exceeds the byte limit")
    try:
        text = raw.decode("utf-8", errors="strict")
        _check_json_depth(text)
        catalog = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_int=_bounded_int,
            parse_float=_finite_float,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CatalogValidationError("snapshot is not valid UTF-8 JSON") from exc

    _bound_strings(catalog)
    if not isinstance(catalog, dict):
        raise CatalogValidationError("catalog root must be an object")
    required = {"catalogVersion", "dateReleased", "count", "vulnerabilities"}
    if not required.issubset(catalog):
        raise CatalogValidationError("catalog is missing required top-level fields")
    if not isinstance(catalog["catalogVersion"], str) or not catalog["catalogVersion"].strip():
        raise CatalogValidationError("catalogVersion must be non-empty")
    _date_time_field(catalog["dateReleased"], "dateReleased")
    entries = catalog["vulnerabilities"]
    if not isinstance(catalog["count"], int) or isinstance(catalog["count"], bool):
        raise CatalogValidationError("count must be an integer")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise CatalogValidationError("vulnerabilities must be a bounded array")
    if catalog["count"] != len(entries):
        raise CatalogValidationError("catalog count does not match vulnerabilities length")

    seen = set()
    required_entry = {
        "cveID", "vendorProject", "product", "vulnerabilityName",
        "dateAdded", "shortDescription", "requiredAction", "dueDate",
    }
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not required_entry.issubset(entry):
            raise CatalogValidationError(f"entry {index} is missing required fields")
        cve = entry["cveID"]
        if not isinstance(cve, str) or not _CVE.fullmatch(cve):
            raise CatalogValidationError(f"entry {index} has an invalid CVE identifier")
        if cve in seen:
            raise CatalogValidationError("catalog contains duplicate CVE identifiers")
        seen.add(cve)
        for field in ("vendorProject", "product", "vulnerabilityName",
                      "shortDescription", "requiredAction"):
            if not isinstance(entry[field], str):
                raise CatalogValidationError(f"entry {index} {field} must be a string")
        _date_field(entry["dateAdded"], f"entry {index} dateAdded")
        _date_field(entry["dueDate"], f"entry {index} dueDate")
        for field in ("knownRansomwareCampaignUse", "forensicTriage", "notes"):
            if field in entry and not isinstance(entry[field], str):
                raise CatalogValidationError(f"entry {index} {field} must be a string")
        # The upstream schema documents these fields as strings; its descriptions
        # constrain their values. Enforce those documented enums explicitly.
        if "knownRansomwareCampaignUse" in entry and entry["knownRansomwareCampaignUse"] not in {"Known", "Unknown"}:
            raise CatalogValidationError(
                f"entry {index} knownRansomwareCampaignUse must be Known or Unknown"
            )
        if "forensicTriage" in entry and entry["forensicTriage"] not in {"Yes", "No"}:
            raise CatalogValidationError(
                f"entry {index} forensicTriage must be Yes or No"
            )
        if "cwes" in entry:
            if not isinstance(entry["cwes"], list):
                raise CatalogValidationError(f"entry {index} cwes must be an array")
            for cwe in entry["cwes"]:
                if not isinstance(cwe, str) or not _CWE.fullmatch(cwe):
                    raise CatalogValidationError(f"entry {index} contains an invalid CWE identifier")

    return {
        "catalog": catalog,
        "catalog_version": catalog["catalogVersion"],
        "date_released": catalog["dateReleased"],
        "entry_count": len(entries),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "validation": "passed",
        "trust_note": (
            "Schema and consistency checks passed; SHA-256 identifies these bytes "
            "but does not authenticate the publisher or establish local exploitability."
        ),
    }
