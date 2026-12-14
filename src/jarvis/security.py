"""Permission checks and append-only audit events for local tools."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ApprovalRequired(PermissionError):
    """Raised when an action needs explicit user approval."""


class SecurityPolicy:
    """Small explicit policy; never infer permission from an LLM request."""

    def __init__(self, approval_callback=None):
        self.approval_callback = approval_callback or self._console_approval

    @staticmethod
    def _console_approval(tool_name: str, arguments: dict[str, Any]) -> bool:
        print(f"\nGODMAN wants to run: {tool_name}")
        print(f"Arguments: {json.dumps(arguments, ensure_ascii=False, indent=2)}")
        answer = input("Approve this action? Type YES: ").strip()
        return answer == "YES"

    def authorize(self, tool_name: str, arguments: dict[str, Any], *, risk: str) -> None:
        if risk == "read":
            return
        if risk not in {"write", "external", "system"}:
            raise ValueError(f"Unknown risk class: {risk}")
        if not self.approval_callback(tool_name, arguments):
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

    @staticmethod
    def _bounded_audit_text(value: str, *, field: str, max_length: int, required: bool = True) -> str:
        if not isinstance(value, str):
            raise TypeError(f"{field} must be text")
        if required and not value.strip():
            raise ValueError(f"{field} must not be empty")
        # Prevent control characters from forging records in downstream text exports.
        value = value.replace("\\", "\\\\").replace("\r", "\\r").replace("\\n", "\\\\n").replace("\\t", "\\\\t").replace("\\x00", "\\\\0")
        return value[:max_length]

    def record(self, tool_name: str, risk: str, outcome: str, details: str = "") -> None:
        tool_name = self._bounded_audit_text(tool_name, field="tool_name", max_length=128)
        risk = self._bounded_audit_text(risk, field="risk", max_length=32)
        outcome = self._bounded_audit_text(outcome, field="outcome", max_length=64)
        details = self._bounded_audit_text(details, field="details", max_length=2000, required=False)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tool_audit(created_at, tool_name, risk, outcome, details) VALUES (?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), tool_name, risk, outcome, details),
            )

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, tool_name, risk, outcome, details FROM tool_audit ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
        keys = ("id", "created_at", "tool_name", "risk", "outcome", "details")
        return [dict(zip(keys, row)) for row in rows]
