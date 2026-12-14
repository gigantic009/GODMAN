"""Regression tests for security policy request-envelope validation."""
import pytest

from jarvis.security import ApprovalRequired, SecurityPolicy


def test_read_action_validates_envelope_before_bypass():
    policy = SecurityPolicy(approval_callback=lambda *_: pytest.fail("read should not prompt"))
    policy.authorize("status", {}, risk="read")


@pytest.mark.parametrize("tool_name", ["", "   ", None, 7])
def test_invalid_tool_name_is_rejected(tool_name):
    with pytest.raises(ValueError):
        SecurityPolicy().authorize(tool_name, {}, risk="read")


@pytest.mark.parametrize("arguments", [None, [], "x", 1])
def test_non_dict_arguments_are_rejected(arguments):
    with pytest.raises(ValueError):
        SecurityPolicy().authorize("status", arguments, risk="read")


def test_unknown_risk_is_rejected_before_callback():
    policy = SecurityPolicy(approval_callback=lambda *_: pytest.fail("must not prompt"))
    with pytest.raises(ValueError):
        policy.authorize("status", {}, risk="admin")


def test_write_still_requires_approval():
    policy = SecurityPolicy(approval_callback=lambda *_: False)
    with pytest.raises(ApprovalRequired):
        policy.authorize("change", {}, risk="write")


def test_approved_system_action_calls_callback():
    calls = []
    policy = SecurityPolicy(approval_callback=lambda name, args: calls.append((name, args)) or True)
    policy.authorize("system_task", {"scope": "local"}, risk="system")
    assert calls == [("system_task", {"scope": "local"})]
