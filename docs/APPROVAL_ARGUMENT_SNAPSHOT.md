# Approval argument snapshot hardening

GODMAN validates a tool request envelope before applying its risk policy. For approval-requiring actions, the policy creates a canonical JSON snapshot and passes that detached snapshot to the approval callback.

## Guarantees in this change

- Tool names must be non-empty strings; surrounding whitespace is removed.
- Arguments must be dictionaries containing JSON-compatible values.
- Non-finite floats, arbitrary Python objects, and unserializable structures are rejected.
- Encoded arguments are limited to 64 KiB before any approval callback is invoked.
- Approval callbacks receive a detached nested snapshot, so mutating that snapshot cannot alter the caller's original arguments.
- The risk value must be one of the explicit classes: `read`, `write`, `external`, or `system`.

## Limitations

This is a validation and mutation-isolation improvement, not owner authentication or cryptographic authorization. The approval callback still receives a human-readable request and may return a boolean. There is no action-bound signed approval token, expiry, replay ledger, tool-specific schema validation, or protected policy store in this change.

A production execution pipeline should additionally bind approval to the exact registered tool, schema-validated arguments, target scope, risk, policy version, and execution digest; then consume the approval once and verify the action's result. Read-only classification must come from trusted tool registry metadata, not from an LLM-controlled field.
