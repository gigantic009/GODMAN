"""Permission checks and append-only audit events for local tools."""
from __future__ import annotations

import json
import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ApprovalRequired(PermissionError):
    """Raised when an action needs explicit user approval."""


class SecurityPolicy:
    """Validate tool requests before applying least-privilege risk policy."""

    MAX_TOOL_NAME = 128
    MAX_ARGUMENT_BYTES = 65536
    MAX_ARGUMENT_DEPTH = 64
    MAX_ARGUMENT_NODES = 10000
    MAX_STRING_CHARS = 16384
    MAX_KEY_CHARS = 1024
    RISKS = frozenset({"read", "write", "external", "system"})

    def __init__(self, approval_callback=None):
        self.approval_callback = approval_callback or self._console_approval

    @staticmethod
    def _console_approval(tool_name: str, arguments: dict[str, Any]) -> bool:
        print(f"\nGODMAN wants to run: {tool_name}")
        print(f"Arguments: {json.dumps(arguments, ensure_ascii=False, indent=2)}")
        answer = input("Approve this action? Type YES: ").strip()
        return answer == "YES"

    @classmethod
    def _snapshot_arguments(cls, arguments: dict[str, Any]) -> dict[str, Any]:
        nodes = 0

        def validate(value: Any, depth: int) -> None:
            nonlocal nodes
            nodes += 1
            if nodes > cls.MAX_ARGUMENT_NODES:
                raise ValueError("Tool arguments exceed the maximum value count")
            if depth > cls.MAX_ARGUMENT_DEPTH:
                raise ValueError("Tool arguments exceed the maximum nesting depth")
            if value is None or type(value) in (bool, int):
                return
            if type(value) is str:
                if len(value) > cls.MAX_STRING_CHARS:
                    raise ValueError("Tool argument string exceeds the character limit")
                try:
                    value.encode("utf-8", errors="strict")
                except UnicodeEncodeError as exc:
                    raise ValueError("Tool argument strings must be valid Unicode") from exc
                return
            if type(value) is float:
                if not math.isfinite(value):
                    raise ValueError("Tool arguments must not contain non-finite numbers")
                return
            if type(value) is list:
                for item in value:
                    validate(item, depth + 1)
                return
            if type(value) is dict:
                for key, item in value.items():
                    if type(key) is not str:
                        raise ValueError("Tool argument object keys must be strings")
                    if len(key) > cls.MAX_KEY_CHARS:
                        raise ValueError("Tool argument object key exceeds the character limit")
                    try:
                        key.encode("utf-8", errors="strict")
                    except UnicodeEncodeError as exc:
                        raise ValueError("Tool argument keys must be valid Unicode") from exc
                    validate(item, depth + 1)
                return
            raise ValueError(f"Unsupported tool argument value: {type(value).__name__}")

        validate(arguments, 0)
        encoded = json.dumps(
            arguments, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        if len(encoded.encode("utf-8")) > cls.MAX_ARGUMENT_BYTES:
            raise ValueError("Tool arguments exceed the 64 KiB approval limit")
        # JSON round-trip gives the callback a detached, normalized snapshot.
        return json.loads(encoded)

    def authorize(self, tool_name: str, arguments: dict[str, Any], *, risk: str) -> None:
        if type(tool_name) is not str or not tool_name or tool_name != tool_name.strip():
            raise ValueError("Tool name must be a non-empty, unpadded string")
        if len(tool_name) > self.MAX_TOOL_NAME:
            raise ValueError("Tool name exceeds the 128-character limit")
        if type(risk) is not str or risk not in self.RISKS:
            raise ValueError(f"Unknown risk class: {risk}")
        if type(arguments) is not dict:
            raise ValueError("Tool arguments must be a dictionary")

        snapshot = self._snapshot_arguments(arguments)
        if risk == "read":
            return
        if not self.approval_callback(tool_name, snapshot):
            raise ApprovalRequired(f"User declined action: {tool_name}")


class AuditLog:
    """SQLite-backed audit log. Arguments are redacted by callers before logging."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tool_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details TEXT NOT NULL
                )
            """)

    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def record(self, tool_name: str, risk: str, outcome: str, details: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tool_audit(created_at, tool_name, risk, outcome, details) VALUES (?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), tool_name, risk, outcome, details[:2000]),
            )

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, tool_name, risk, outcome, details FROM tool_audit ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
        keys = ("id", "created_at", "tool_name", "risk", "outcome", "details")
        return [dict(zip(keys, row)) for row in rows]
