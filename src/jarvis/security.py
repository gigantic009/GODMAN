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
    """Small explicit policy; never infer permission from an LLM request."""

    _RISKS = frozenset({"read", "write", "external", "system"})
    _MAX_APPROVAL_ARGUMENT_BYTES = 64 * 1024
    _MAX_JSON_DEPTH = 64
    _MAX_JSON_NODES = 10_000

    def __init__(self, approval_callback=None):
        self.approval_callback = approval_callback or self._console_approval

    @staticmethod
    def _console_approval(tool_name: str, arguments: dict[str, Any]) -> bool:
        print(f"\\nGODMAN wants to run: {tool_name}")
        print(f"Arguments: {json.dumps(arguments, ensure_ascii=False, indent=2)}")
        answer = input("Approve this action? Type YES: ").strip()
        return answer == "YES"

    @classmethod
    def _validate_json_value(cls, value: Any, *, depth: int, budget: list[int]) -> None:
        budget[0] += 1
        if budget[0] > cls._MAX_JSON_NODES or depth > cls._MAX_JSON_DEPTH:
            raise ValueError("Tool arguments exceed JSON complexity limits")

        value_type = type(value)
        if value is None or value_type in (str, bool, int, float):
            if value_type is float and not math.isfinite(value):
                raise ValueError("Non-finite numbers are not valid approval arguments")
            return
        if value_type is list:
            for item in value:
                cls._validate_json_value(item, depth=depth + 1, budget=budget)
            return
        if value_type is dict:
            for key, item in value.items():
                if type(key) is not str:
                    raise ValueError("JSON object keys must be strings")
                cls._validate_json_value(item, depth=depth + 1, budget=budget)
            return
        raise ValueError(f"Unsupported JSON argument type: {value_type.__name__}")

    @classmethod
    def _validated_snapshot(cls, tool_name: Any, arguments: Any, risk: Any):
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError("Tool name must be a non-empty string")
        if type(arguments) is not dict:
            raise ValueError("Tool arguments must be a dictionary")
        if not isinstance(risk, str) or risk not in cls._RISKS:
            raise ValueError(f"Unknown risk class: {risk}")

        # Reject Python-to-JSON coercions and pathological nesting before serialization.
        cls._validate_json_value(arguments, depth=0, budget=[0])
        try:
            encoded = json.dumps(
                arguments, ensure_ascii=False, allow_nan=False, sort_keys=True,
                separators=(",", ":"),
            )
            if len(encoded.encode("utf-8")) > cls._MAX_APPROVAL_ARGUMENT_BYTES:
                raise ValueError("Tool arguments exceed the approval display limit")
            snapshot = json.loads(encoded)
        except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
            raise ValueError("Tool arguments must be bounded, valid JSON data") from exc
        if tool_name != tool_name.strip():
            raise ValueError("Tool name must not contain leading or trailing whitespace")
        return tool_name, snapshot, risk

    def authorize(self, tool_name: str, arguments: dict[str, Any], *, risk: str) -> None:
        name, snapshot, validated_risk = self._validated_snapshot(tool_name, arguments, risk)
        if validated_risk == "read":
            return
        # Approval sees a detached snapshot, never the caller's mutable object.
        if not self.approval_callback(name, snapshot):
            raise ApprovalRequired(f"User declined action: {name}")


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
