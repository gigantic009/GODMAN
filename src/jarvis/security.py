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

    MAX_TOOL_NAME = 128
    MAX_RISK = 32
    MAX_OUTCOME = 64
    MAX_DETAILS = 2000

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
    def _require_bounded_text(name: str, value: str, maximum: int) -> None:
        if not isinstance(value, str):
            raise ValueError(f"{name} must be text")
        if not value or len(value) > maximum:
            raise ValueError(f"{name} must contain 1 to {maximum} characters")
        if "\x00" in value:
            raise ValueError(f"{name} must not contain NUL")

    def record(self, tool_name: str, risk: str, outcome: str, details: str = "") -> None:
        self._require_bounded_text("tool_name", tool_name, self.MAX_TOOL_NAME)
        self._require_bounded_text("risk", risk, self.MAX_RISK)
        self._require_bounded_text("outcome", outcome, self.MAX_OUTCOME)
        if not isinstance(details, str):
            raise ValueError("details must be text")
        if "\x00" in details:
            raise ValueError("details must not contain NUL")
        details = details[: self.MAX_DETAILS]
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
