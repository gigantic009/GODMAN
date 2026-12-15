# Canonical Tool Authorization Envelope

This change hardens the existing GODMAN tool boundary without adding a second policy engine.

## Invariants

- Only registered `Tool` objects may enter the registry.
- Tool names must be nonempty strings without leading/trailing whitespace.
- Risk must be one of `read`, `write`, `external`, or `system`; unknown values fail closed.
- Handlers must be callable and parameter metadata must be a dictionary.
- Execution arguments must be dictionaries with string keys.
- The policy validates the envelope before the read-only fast path.
- An approval callback must be callable when supplied; only explicit `None` selects console approval.
- `None` execution arguments are treated as an empty object for existing no-argument tool compatibility. Other malformed values are rejected rather than coerced.

## Scope and limitations

This is defense-in-depth for local metadata and dispatch. It does not authenticate the owner, validate each tool's complete JSON Schema, establish handler safety, bind approval to exact normalized parameters, or prevent a trusted registration from misclassifying a dangerous tool as read-only. Tool definitions and risk labels must originate from trusted application code. No test execution or CI pass is claimed by this change alone.

## Research basis

The OWASP AI Agent Security Cheat Sheet (retrieved 15 December 2026) recommends separating agent proposals from execution authorization, failing closed on unknown tools and policy errors, and requiring action-bound approvals for consequential operations:
https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html

OWASP Agent Control Standard describes runtime policy hooks outside the agent's context, with explicit decisions and traceable execution:
https://genai.owasp.org/resource/agent-control-standard-acs/
