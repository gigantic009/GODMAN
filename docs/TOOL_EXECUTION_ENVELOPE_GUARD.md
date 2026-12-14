# Tool execution envelope guard

## Purpose

The registry is a trust boundary between model-generated tool requests and Python handlers. Model output and caller-provided objects must not be silently coerced into a different request.

## Controls in this change

- Registration accepts only `Tool` objects with nonempty, unpadded string names.
- Tool risk must be one of the registry's explicit classes: `read`, `write`, `external`, or `system`.
- Handlers must be callable.
- Execution rejects malformed tool names and unknown registry entries.
- Omitted arguments (`None`) map to an empty object; other non-dictionary values are rejected rather than truthiness-coerced.
- Argument keys must be strings before policy evaluation and handler invocation.

## Limitations

This is a narrow in-process validation layer. It does not fully validate arguments against JSON Schema, authenticate the owner, sandbox handlers, defend against arbitrary Python-process compromise, or guarantee that audit storage is tamper-proof. Risk labels are still trusted declarations. High-impact tools need independent policy, exact-action approval, least-privilege OS controls, and tested execution/rollback behavior.

## Validation

Regression tests are provided in `tests/test_tool_execution_envelope.py`. They have been authored but must run in CI and the project's supported environments before this change is considered validated.
