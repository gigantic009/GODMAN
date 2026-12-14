# Registered Tool Definition Integrity

GODMAN now fingerprints each registered tool's model-visible definition at registration. The SHA-256 fingerprint covers the exact tool name, description, declared risk class, parameter schema, and strict-mode flag using canonical JSON serialization.

## Enforcement

- Registration stores a deep copy of the caller's parameter schema.
- Model-facing schema responses are detached deep copies.
- Immediately before policy authorization and handler invocation, the registry recomputes the definition fingerprint and fails closed on drift.
- A changed name, description, risk declaration, or schema cannot silently alter the registered capability contract.

This is an in-process integrity tripwire, not a trust root. An attacker who can arbitrarily modify the Python process or both the registry and its fingerprint map can bypass it. It does not hash handler code, authenticate a tool publisher, sandbox the handler, or replace OS-level least privilege. Python's process memory remains inside the same trust boundary.

## References

- OWASP MCP Security Cheat Sheet: tool schema integrity and hashing the complete definition, not description-only metadata: https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html
- OWASP GenAI Agentic Applications ASI02: Tool Misuse and Exploitation, including policy enforcement outside model reasoning: https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/

## Validation

Regression tests are provided for registration-time copy isolation, model-output copy isolation, and fail-closed detection of schema/metadata drift before handler invocation. Run the repository's normal pytest suite and CI before merge; these tests have not been executed locally as part of this change.
