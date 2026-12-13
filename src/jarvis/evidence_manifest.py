"""Tamper-evident manifest helpers for caller-supplied GODMAN evidence.

Hashes detect changes only when the expected manifest/root is protected elsewhere.
They do not authenticate a collector, prove truth, or provide immutable storage.
"""
from __future__ import annotations

import hashlib
import json
from typing import Iterable

MAX_RECORDS = 10_000
ZERO_HASH = "0" * 64
MANIFEST_VERSION = 1


def canonical_record(record: dict) -> bytes:
    """Serialize a JSON object deterministically and reject non-JSON values."""
    if not isinstance(record, dict) or any(not isinstance(key, str) for key in record):
        raise ValueError("evidence record must be an object with string keys")
    try:
        encoded = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        return encoded.encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("evidence record is not valid canonical JSON") from exc


def build_manifest(records: Iterable[dict]) -> dict:
    """Build a bounded sequence/hash-chain manifest without copying raw evidence."""
    entries = []
    previous = ZERO_HASH
    for sequence, record in enumerate(records, start=1):
        if sequence > MAX_RECORDS:
            raise ValueError(f"evidence exceeds safety limit ({MAX_RECORDS})")
        record_hash = hashlib.sha256(canonical_record(record)).hexdigest()
        chain_input = json.dumps(
            {"sequence": sequence, "previous": previous, "record_sha256": record_hash},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii")
        chain_hash = hashlib.sha256(chain_input).hexdigest()
        entries.append({
            "sequence": sequence,
            "record_sha256": record_hash,
            "previous_chain_sha256": previous,
            "chain_sha256": chain_hash,
        })
        previous = chain_hash

    return {
        "manifest_version": MANIFEST_VERSION,
        "hash_algorithm": "sha256",
        "record_count": len(entries),
        "entries": entries,
        "root_sha256": previous,
        "trust_note": (
            "Tamper-evident only. Protect/export the root independently; this manifest "
            "does not authenticate the source, prove evidence truth, or prevent deletion."
        ),
    }


def verify_manifest(records: Iterable[dict], manifest: dict) -> bool:
    """Return whether records reproduce the supplied manifest exactly, including JSON types."""
    if not isinstance(manifest, dict):
        return False
    try:
        expected = build_manifest(records)
        # Python dict equality treats True == 1 and 1.0 == 1. Compare canonical
        # JSON instead so type substitutions in numeric fields are detected.
        supplied_bytes = json.dumps(
            manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        expected_bytes = json.dumps(
            expected, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        return supplied_bytes == expected_bytes
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return False
