"""Strict, offline validation for CISA KEV JSON catalog bytes.

This module performs no network access and never treats catalog data as authority
for host actions. It validates core shape and semantic invariants; full official
JSON Schema validation and provenance/storage are separate future work.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime
from typing import Any

MAX_CATALOG_BYTES = 25 * 1024 * 1024
MAX_VULNERABILITIES = 100_000
_CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
_CWE_ID = re.compile(r"^CWE-[0-9]{1,7}$")
_RELEASE_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]+)?Z$")
_REQUIRED_ENTRY_FIELDS = {
    "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
    "shortDescription", "requiredAction", "dueDate",
}
_OPTIONAL_ENTRY_FIELDS = {"knownRansomwareCampaignUse", "notes", "cwes", "forensicTriage"}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise ValueError("nonstandard_json_constant")


def _reject_surrogates(value: Any) -> None:
    """Reject escaped lone UTF-16 surrogates before data reaches report encoders."""
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in current):
                raise ValueError("unicode_surrogate")
        elif isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)


def _bounded_text(value: Any, field: str, limit: int) -> None:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"invalid_{field}")


def _iso_date(value: Any, field: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"invalid_{field}")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"invalid_{field}") from exc
    if parsed.isoformat() != value:
        raise ValueError(f"invalid_{field}")


def validate_catalog_bytes(raw: bytes) -> dict[str, Any]:
    """Parse bounded UTF-8 JSON and validate KEV core/semantic invariants.

    Raises ValueError with stable, non-sensitive error codes. Input is inert data:
    callers must not execute, open, or follow strings found in the catalog.
    """
    if not isinstance(raw, bytes):
        raise ValueError("input_must_be_bytes")
    if len(raw) > MAX_CATALOG_BYTES:
        raise ValueError("catalog_too_large")
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        code = str(exc) if isinstance(exc, ValueError) and str(exc).isidentifier() else "invalid_json"
        raise ValueError(code) from None

    if not isinstance(document, dict):
        raise ValueError("invalid_catalog_root")
    required_root = {"catalogVersion", "dateReleased", "count", "vulnerabilities"}
    if not required_root.issubset(document):
        raise ValueError("missing_catalog_fields")
    _bounded_text(document["catalogVersion"], "catalog_version", 64)
    released = document["dateReleased"]
    if not isinstance(released, str):
        raise ValueError("invalid_date_released")
    try:
        datetime.fromisoformat(released.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("invalid_date_released") from None
    count = document["count"]
    entries = document["vulnerabilities"]
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise ValueError("invalid_count")
    if not isinstance(entries, list) or len(entries) > MAX_VULNERABILITIES:
        raise ValueError("invalid_vulnerability_list")
    if count != len(entries):
        raise ValueError("count_mismatch")

    seen: set[str] = set()
    allowed = _REQUIRED_ENTRY_FIELDS | _OPTIONAL_ENTRY_FIELDS
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid_vulnerability_record")
        if not _REQUIRED_ENTRY_FIELDS.issubset(entry) or set(entry) - allowed:
            raise ValueError("invalid_vulnerability_fields")
        cve_id = entry["cveID"]
        if not isinstance(cve_id, str) or not _CVE_ID.fullmatch(cve_id):
            raise ValueError("invalid_cve_id")
        if cve_id in seen:
            raise ValueError("duplicate_cve_id")
        seen.add(cve_id)
        for field, limit in (
            ("vendorProject", 512), ("product", 2048), ("vulnerabilityName", 1024),
            ("shortDescription", 8192), ("requiredAction", 8192),
        ):
            _bounded_text(entry[field], field, limit)
        _iso_date(entry["dateAdded"], "date_added")
        _iso_date(entry["dueDate"], "due_date")
        ransomware = entry.get("knownRansomwareCampaignUse")
        if ransomware is not None and ransomware not in ("Known", "Unknown"):
            raise ValueError("invalid_ransomware_value")
        triage = entry.get("forensicTriage")
        if triage is not None and triage not in ("Yes", "No"):
            raise ValueError("invalid_forensic_triage")
        notes = entry.get("notes")
        if notes is not None:
            _bounded_text(notes, "notes", 8192)
        cwes = entry.get("cwes")
        if cwes is not None and (
            not isinstance(cwes, list) or len(cwes) > 100
            or any(not isinstance(cwe, str) or not _CWE_ID.fullmatch(cwe) for cwe in cwes)
        ):
            raise ValueError("invalid_cwes")

    return document
