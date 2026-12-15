# Security Policy Envelope Validation

## Problem

The policy's prior `authorize()` implementation allowed the `read` risk fast path to return before validating the tool identifier, risk value, and argument container. A caller could pass malformed data or an unknown risk label and receive a read-path allow decision. The constructor also used truthiness to select its default approval callback, so invalid falsey callback values silently fell back to console approval.

## Change

The policy now validates the complete basic envelope before any risk-based shortcut:

- Tool name must be a non-empty string with no leading/trailing whitespace.
- Risk must be one of the explicit classes: `read`, `write`, `external`, or `system`.
- Arguments must be a dictionary with string keys.
- A supplied approval callback must be callable; only `None` selects the default console callback.
- Read actions still skip interactive approval, but only after envelope validation.
- Non-read actions invoke the approval callback after validation and raise `ApprovalRequired` when declined.

## Tests

`tests/test_security_policy_envelope.py` uses standard-library `unittest` and covers valid read, unknown risk, malformed argument containers, non-string keys, invalid tool names, invalid callbacks, callback invocation, and denied writes.

## Limitations

This is input-shape and risk-label validation, not owner authentication or authorization by resource scope. It does not validate each tool's JSON Schema, bind approval to a canonical action, protect policy state from process compromise, or sandbox handlers. A string label of `read` still relies on trusted registry metadata; callers must not be allowed to choose risk labels arbitrarily. The change should be integrated with registry-level validation and exact-action approval before production use.
