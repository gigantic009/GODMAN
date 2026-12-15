"""Permission checks and append-only audit events for local tools."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


class ApprovalRequired(PermissionError):
    """Raised when an action needs explicit user approval."""


_ALLOWED_RISKS = frozenset({"read", "write", "external", "system"})


def validate_tool_envelope(tool_name: str, arguments: Any, risk: str) -> dict[str, Any]:
    """Validate untrusted tool-call metadata before any authorization fast path."""
    if not isinstance(tool_name, str) or not tool_name or tool_name != tool_name.strip():
        raise ValueError("Tool name must be a nonempty, unpadded string.")
    if not isinstance(risk, str) or risk not in _ALLOWED_RISKS:
        raise ValueError(f"Unknown risk class: {risk!r}")
    if not isinstance(arguments, dict):
        raise TypeError("Tool arguments must be a dictionary.")
    if any(not isinstance(key, str) for key in arguments):
        raise TypeError("Tool argument keys must be strings.")
    return arguments


class SecurityPolicy:
    """Small explicit policy; never infer permission from an LLM request."""

    def __init__(self, approval_callback: Callable[[str, dict[str, Any]], bool] | None = None):
        if approval_callback is not None and not callable(approval_callback):
            raise TypeError("Approval callback must be callable or None.")
        self.approval_callback = self._console_approval if approval_callback is None else approval_callback

    @staticmethod
    def _console_approval(tool_name: str, arguments: dict[str, Any]) -> bool:
        print(f"\\nGODMAN wants to run: {tool_name}")
        print(f"Arguments: {json.dumps(arguments, ensure_ascii=False, indent=2)}")
        answer = input("Approve this action? Type YES: ").strip()
        return answer == "YES"

    def authorize(self, tool_name: str, arguments: dict[str, Any], *, risk: str) -> None:
        args = validate_tool_envelope(tool_name, arguments, risk)
        if risk == "read":
            return
        if not self.approval_callback(tool_name, args):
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
