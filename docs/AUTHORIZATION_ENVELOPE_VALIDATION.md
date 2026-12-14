# Authorization Envelope Validation

## Purpose

GODMAN's local tool policy must validate the complete authorization envelope before granting any risk-class fast path. A tool's declared risk is trusted registry metadata, but malformed or unknown risk labels must never accidentally receive read-only treatment.

## Invariants

- Tool identifiers are non-empty and cannot contain leading or trailing whitespace.
- Risk labels must be one of `read`, `write`, `external`, or `system`.
- Arguments must be a dictionary representing a JSON object.
- Argument keys must be strings.
- Only a fully validated `read` envelope skips the approval callback.
- Unknown risks and malformed argument structures fail closed.

## Scope and limitations

This validates the policy-call boundary; it does not authenticate the human owner, validate each tool's full JSON Schema, protect the Python process from compromise, or bind an approval to an execution token. Tool handlers and risk labels remain trusted in-process code. The policy should be paired with registry schema validation, exact-action approval, least-privilege OS controls, and auditable execution.

## Research basis

OWASP's AI Agent Security Cheat Sheet recommends that authorization be enforced in the execution component outside the agent's context, that unknown tools fail closed, and that approvals be checked against the current actor and exact tool call. See https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
