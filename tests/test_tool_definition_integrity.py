"""Regression tests for immutable, integrity-pinned tool definitions."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pytest
from jarvis.tools import Tool, ToolRegistry
from jarvis.security import AuditLog, SecurityPolicy


def registry(tmp_path):
    return ToolRegistry(SecurityPolicy(lambda _name, _args: True), AuditLog(tmp_path / "audit.sqlite3"))


def tool(parameters=None, handler=None):
    return Tool("safe_read", "Read harmless fixture data.", "read", handler or (lambda: "ok"),
                parameters or {"type": "object", "properties": {}, "additionalProperties": False})


def test_registration_copies_caller_schema(tmp_path):
    schema = {"type": "object", "properties": {}, "additionalProperties": False}
    r = registry(tmp_path)
    r.register(tool(schema))
    schema["additionalProperties"] = True
    assert r.execute("safe_read") == "ok"


def test_model_schema_is_detached(tmp_path):
    r = registry(tmp_path)
    r.register(tool())
    r.model_tools()[0]["parameters"]["additionalProperties"] = True
    assert r.execute("safe_read") == "ok"


def test_internal_schema_drift_fails_closed_before_handler(tmp_path):
    called = []
    r = registry(tmp_path)
    r.register(tool(handler=lambda: called.append(True)))
    r._tools["safe_read"].parameters["additionalProperties"] = True
    with pytest.raises(PermissionError, match="definition changed"):
        r.execute("safe_read")
    assert called == []


def test_description_or_risk_drift_detected(tmp_path):
    r = registry(tmp_path)
    r.register(tool())
    original = r._tools["safe_read"]
    r._tools["safe_read"] = Tool(original.name, original.description, "system", original.handler, original.parameters)
    with pytest.raises(PermissionError, match="definition changed"):
        r.execute("safe_read")
