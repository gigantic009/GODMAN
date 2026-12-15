"""Permission checks and append-only audit events for local tools."""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# Redact common credential forms from exception/tool details before persistence.
# This is defense-in-depth, not a substitute for structured, allow-listed audit fields.
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:password|passwd|api[_-]?key|secret|token|access[_-]?token|"
    r"refresh[_-]?token|authorization|credential)\b\s*[:=]\s*)([^\s,;]+)"
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+")
_OPENAI_STYLE_KEY = re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")


def redact_audit_details(details: Any, max_chars: int = 2000) -> str:
    """Bound and redact obvious credential patterns in free-form audit details."""
    text = str(details)[:max_chars]
    text = _SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", text)
    text = _BEARER.sub(r"\1[REDACTED]", text)
    return _OPENAI_STYLE_KEY.sub("[REDACTED_KEY]", text)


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
    """SQLite-backed audit log with bounded, best-effort secret redaction."""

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
        safe_details = redact_audit_details(details)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO tool_audit(created_at, tool_name, risk, outcome, details) VALUES (?, ?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), tool_name, risk, outcome, safe_details),
            )

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, tool_name, risk, outcome, details FROM tool_audit ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
        keys = ("id", "created_at", "tool_name", "risk", "outcome", "details")
        return [dict(zip(keys, row)) for row in rows]
