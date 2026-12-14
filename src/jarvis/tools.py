"""Explicit, allow-listed local tools. No arbitrary shell execution exists here."""
from __future__ import annotations

import copy
import json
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

    MAX_SCHEMA_BYTES = 65536
    MAX_TOOL_NAME = 128
    MAX_DESCRIPTION_CHARS = 4096
    RISKS = frozenset({"read", "write", "external", "system"})

    @classmethod
    def _validated_schema_snapshot(cls, schema: dict[str, Any]) -> dict[str, Any]:
        if type(schema) is not dict or schema.get("type") != "object":
            raise ValueError("Tool parameters must be a JSON Schema object")
        properties = schema.get("properties")
        required = schema.get("required")
        if type(properties) is not dict or type(required) is not list:
            raise ValueError("Tool schema requires object properties and a required list")
        if schema.get("additionalProperties") is not False:
            raise ValueError("Tool schema must explicitly disable additional properties")
        if any(type(key) is not str for key in properties):
            raise ValueError("Tool schema property names must be strings")
        if any(type(key) is not str or key not in properties for key in required):
            raise ValueError("Required schema fields must name declared properties")
        try:
            encoded = json.dumps(schema, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Tool schema must contain only finite JSON values") from exc
        if len(encoded.encode("utf-8")) > cls.MAX_SCHEMA_BYTES:
            raise ValueError("Tool schema exceeds the 64 KiB limit")
        return copy.deepcopy(schema)

    def register(self, tool: Tool) -> None:
        if type(tool) is not Tool:
            raise ValueError("Only explicit Tool definitions may be registered")
        if type(tool.name) is not str or not tool.name or tool.name != tool.name.strip():
            raise ValueError("Tool name must be a non-empty, unpadded string")
        if len(tool.name) > self.MAX_TOOL_NAME:
            raise ValueError("Tool name exceeds the 128-character limit")
        if type(tool.description) is not str or not tool.description.strip():
            raise ValueError("Tool description must be a non-empty string")
        if len(tool.description) > self.MAX_DESCRIPTION_CHARS:
            raise ValueError("Tool description exceeds the 4096-character limit")
        if type(tool.risk) is not str or tool.risk not in self.RISKS:
            raise ValueError(f"Unknown tool risk class: {tool.risk}")
        if not callable(tool.handler):
            raise ValueError("Tool handler must be callable")
        schema = self._validated_schema_snapshot(tool.parameters)
        if tool.name in self._tools:
            raise ValueError(f"Tool already registered: {tool.name}")
        # Tool is frozen, but its nested schema dict is mutable. Store our own copy.
        self._tools[tool.name] = Tool(tool.name, tool.description, tool.risk, tool.handler, schema)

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
                "parameters": copy.deepcopy(tool.parameters),
                "strict": True,
            }
            for tool in self._tools.values()
        ]

    def execute(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        if type(name) is not str or name not in self._tools:
            raise KeyError(f"Tool is not allow-listed: {name}")
        # Only None means omitted arguments. Do not mask malformed falsy values.
        args = {} if arguments is None else arguments
        tool = self._tools[name]
        try:
            self.policy.authorize(name, args, risk=tool.risk)
            result = tool.handler(**args)
            self.audit.record(name, tool.risk, "success", "Completed")
            return result
        except ApprovalRequired as exc:
            self.audit.record(name, tool.risk, "denied", str(exc))
            raise
        except Exception as exc:
            self.audit.record(name, tool.risk, "error", type(exc).__name__)
            raise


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
    commands = {"notepad": ["notepad.exe"], "calculator": ["calc.exe"],
                "paint": ["mspaint.exe"], "vscode": ["code"]}
    key = app_name.strip().lower()
    if key not in commands:
        raise ValueError(f"App is not allow-listed. Choose: {', '.join(commands)}")
    if platform.system() != "Windows" and key != "vscode":
        raise OSError("This app launcher currently supports Windows.")
    subprocess.Popen(commands[key], shell=False, close_fds=True)
    return f"Launched {key}."


def _object(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


def build_default_registry(data_dir: str | Path, workspace: str | Path,
                           policy: SecurityPolicy | None = None) -> ToolRegistry:
    audit = AuditLog(Path(data_dir) / "audit.sqlite3")
    registry = ToolRegistry(policy or SecurityPolicy(), audit)
    registry.register(Tool("system_summary", "Read basic operating-system and Python information.", "read",
                           system_summary, _object({}, [])))
    registry.register(Tool("disk_summary", "Read disk capacity for a path.", "read", disk_summary,
                           _object({"path": {"type": "string", "description": "Drive or directory path; use the current directory when unsure"}}, ["path"])))
    registry.register(Tool("list_workspace_files", "List entries inside the configured GODMAN workspace.", "read",
                           lambda relative_path: list_workspace_files(str(workspace), relative_path),
                           _object({"relative_path": {"type": "string"}}, ["relative_path"])))
    registry.register(Tool("read_workspace_file", "Read a UTF-8 file inside the configured GODMAN workspace.", "read",
                           lambda relative_path: read_workspace_file(str(workspace), relative_path),
                           _object({"relative_path": {"type": "string"}}, ["relative_path"])))
    registry.register(Tool("create_workspace_file", "Create a new file inside the workspace; never overwrites. Requires user approval.", "write",
                           lambda relative_path, content: create_workspace_file(str(workspace), relative_path, content),
                           _object({"relative_path": {"type": "string"}, "content": {"type": "string"}}, ["relative_path", "content"])))
    registry.register(Tool("open_app", "Launch an explicitly allow-listed desktop application. Requires user approval.", "system",
                           open_allowlisted_app,
                           _object({"app_name": {"type": "string", "enum": ["notepad", "calculator", "paint", "vscode"]},}, ["app_name"])))
    registry.register(Tool(
        "analyze_security_log",
        "Run bounded defensive heuristic triage on a .log, .txt, .jsonl, or .csv file inside the GODMAN workspace. Does not prove compromise.",
        "read",
        lambda relative_path: analyze_security_log(workspace, relative_path),
        _object({"relative_path": {"type": "string"}}, ["relative_path"]),
    ))
    registry.register(Tool(
        "inspect_file_static",
        "Safely inspect file metadata, magic bytes, SHA-256, and entropy for a file inside the GODMAN workspace. Never executes or uploads the file.",
        "read",
        lambda relative_path: inspect_file_static(workspace, relative_path),
        _object({"relative_path": {"type": "string"}}, ["relative_path"]),
    ))
    registry.register(Tool(
        "sha256_workspace_file",
        "Calculate a local SHA-256 hash for a file inside the GODMAN workspace without executing or uploading it.",
        "read",
        lambda relative_path: sha256_workspace_file(workspace, relative_path),
        _object({"relative_path": {"type": "string"}}, ["relative_path"]),
    ))

    registry.register(Tool(
        "analyze_market_prices",
        "Calculate descriptive technical indicators and configurable price-move events from user-supplied chronological closing prices. No live quote retrieval or trade execution.",
        "read",
        lambda closes, move_threshold: {
            "snapshot": market_snapshot(closes),
            "price_events": detect_price_events(closes, move_threshold),
        },
        _object({
            "closes": {"type": "array", "items": {"type": "number"}, "description": "At least 50 chronological closing prices; validated by the tool"},
            "move_threshold": {"type": "number", "minimum": 0.001, "maximum": 0.99},
        }, ["closes", "move_threshold"]),
    ))

    registry.register(Tool(
        "collect_windows_security_posture",
        "Read a bounded point-in-time Windows Defender, Firewall, BitLocker, and recent hotfix status snapshot. Read-only; no remediation or network scan.",
        "read",
        collect_windows_security_posture,
        _object({}, []),
    ))

    registry.register(Tool(
        "inspect_zip_safety",
        "Inspect ZIP central-directory metadata for suspicious expansion ratios, nested archives, path traversal names, and symlink entries. Never extracts or executes members.",
        "read",
        lambda relative_path: inspect_zip_safety(workspace, relative_path),
        _object({"relative_path": {"type": "string"}}, ["relative_path"]),
    ))
    registry.register(Tool(
        "inspect_windows_firewall",
        "Read Windows Firewall profiles and up to 500 enabled inbound allow rules; generate a conservative baseline plan without changing any setting.",
        "read",
        inspect_windows_firewall,
        _object({}, []),
    ))
    registry.register(Tool(
        "collect_windows_security_events",
        "Collect a bounded, read-only set of local Defender, Security, and System events with message redaction; point-in-time only.",
        "read",
        collect_windows_security_events,
        _object({}, []),
    ))
    registry.register(Tool(
        "analyze_url_structure",
        "Offline structural phishing-URL triage. Does not visit, resolve, or submit the URL; heuristic only.",
        "read",
        analyze_url_structure,
        _object({"url": {"type": "string", "minLength": 1, "maxLength": 4096}}, ["url"]),
    ))
    registry.register(Tool(
        "scan_workspace_with_defender",
        "Run an explicitly approved Microsoft Defender custom scan on a file or subfolder inside the configured GODMAN workspace. May take up to 30 minutes; does not guarantee remediation.",
        "system",
        lambda relative_path: scan_with_microsoft_defender(workspace, relative_path),
        _object({"relative_path": {"type": "string", "description": "Existing file or subfolder relative to the configured GODMAN workspace"}}, ["relative_path"]),
    ))
    return registry
