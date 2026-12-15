"""Explicit, allow-listed local tools. No arbitrary shell execution exists here."""
from __future__ import annotations

import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .security import ApprovalRequired, AuditLog, SecurityPolicy
from .cybersecurity import analyze_security_log, inspect_file_static, sha256_workspace_file
from .markets import market_snapshot, detect_price_events
from .security_posture import collect_windows_security_posture
from .archive_safety import inspect_zip_safety
from .security_scanning import scan_with_microsoft_defender
from .windows_firewall import inspect_windows_firewall
from .windows_events import collect_windows_security_events
from .url_triage import analyze_url_structure


class AuditPersistenceError(RuntimeError):
    """A tool completed, but its success record could not be persisted.

    Callers must not blindly retry: the underlying side effect may already exist.
    The result is retained for reconciliation, but is not treated as audited success.
    """

    def __init__(self, tool_name: str, result: Any):
        super().__init__(
            f"Tool {tool_name!r} completed but its success audit record failed; "
            "reconcile the action before retrying."
        )
        self.tool_name = tool_name
        self.execution_completed = True
        self.result = result


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    risk: str
    handler: Callable[..., Any]
    parameters: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}, "additionalProperties": False})


class ToolRegistry:
    def __init__(self, policy: SecurityPolicy, audit: AuditLog):
        self.policy = policy
        self.audit = audit
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        if tool.name in self._tools:
            raise ValueError(f"Tool already registered: {tool.name}")
        self._tools[tool.name] = tool

    def describe(self) -> list[dict[str, str]]:
        return [{"name": t.name, "description": t.description, "risk": t.risk}
                for t in self._tools.values()]

    def model_tools(self) -> list[dict[str, Any]]:
        """Return OpenAI Responses API function definitions."""
        return [
            {
                "type": "function",
                "name": tool.name,
                "description": f"{tool.description} Risk level: {tool.risk}.",
                "parameters": tool.parameters,
                "strict": True,
            }
            for tool in self._tools.values()
        ]

    def execute(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        if name not in self._tools:
            raise KeyError(f"Tool is not allow-listed: {name}")
        args = arguments or {}
        tool = self._tools[name]
        try:
            self.policy.authorize(name, args, risk=tool.risk)
        except ApprovalRequired as exc:
            try:
                self.audit.record(name, tool.risk, "denied", str(exc))
            except Exception:
                # Preserve the authorization denial; audit availability is reported
                # separately by system health/monitoring rather than masking it.
                pass
            raise

        try:
            result = tool.handler(**args)
        except Exception as exc:
            try:
                self.audit.record(name, tool.risk, "error", type(exc).__name__)
            except Exception:
                # Do not replace the handler's actual exception with a logging error.
                pass
            raise

        try:
            self.audit.record(name, tool.risk, "success", "Completed")
        except Exception as exc:
            raise AuditPersistenceError(name, result) from exc
        return result


def system_summary() -> dict[str, str]:
    return {"os": platform.platform(), "system": platform.system(),
            "release": platform.release(), "machine": platform.machine(),
            "python": platform.python_version(), "processor": platform.processor() or "Unknown"}


def disk_summary(path: str = ".") -> dict[str, int | str]:
    usage = shutil.disk_usage(path)
    return {"path": str(Path(path).resolve()),
            "total_gb": round(usage.total / (1024 ** 3), 2),
            "used_gb": round(usage.used / (1024 ** 3), 2),
            "free_gb": round(usage.free / (1024 ** 3), 2)}


def list_workspace_files(workspace: str, relative_path: str = ".") -> list[str]:
    root = Path(workspace).expanduser().resolve()
    target = (root / relative_path).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Path escapes the configured workspace.")
    if not target.exists():
        raise FileNotFoundError(relative_path)
    if not target.is_dir():
        raise NotADirectoryError(relative_path)
    return sorted(p.name + ("/" if p.is_dir() else "") for p in target.iterdir())[:200]


def read_workspace_file(workspace: str, relative_path: str, max_chars: int = 12000) -> str:
    root = Path(workspace).expanduser().resolve()
    target = (root / relative_path).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Path escapes the configured workspace.")
    if not target.is_file():
        raise FileNotFoundError(relative_path)
    if target.stat().st_size > 1_000_000:
        raise ValueError("File exceeds the 1 MB read limit.")
    return target.read_text(encoding="utf-8", errors="replace")[:max(1, min(max_chars, 12000))]


def create_workspace_file(workspace: str, relative_path: str, content: str) -> str:
    root = Path(workspace).expanduser().resolve()
    target = (root / relative_path).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Path escapes the configured workspace.")
    if target.exists():
        raise FileExistsError("Refusing to overwrite an existing file.")
    if len(content) > 200_000:
        raise ValueError("Content exceeds the 200 KB write limit.")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return str(target)


def open_allowlisted_app(app_name: str) -> str:
    commands = {"notepad": ["notepad.exe"], "calculator": ["calc.exe"]}
    if app_name not in commands:
        raise ValueError(f"Application is not allow-listed: {app_name}")
    subprocess.Popen(commands[app_name])
    return f"Opened {app_name}"
