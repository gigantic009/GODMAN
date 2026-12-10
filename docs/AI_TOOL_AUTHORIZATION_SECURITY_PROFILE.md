# AI Tool Authorization and Audit Security Profile

**Status:** Design and acceptance criteria; not an implemented security control.

This profile defines a security boundary for GODMAN's model-driven tool calls. The model proposes an action; deterministic application code decides whether it is permitted.

## Current boundary and limitations

The README describes an explicit JSON-schema tool registry, risk levels, workspace-constrained file operations, approval for writes/system actions, and a local SQLite tool audit log. The current approval mechanism asks the operator to type `YES`. That is useful friction, but it is not cryptographic owner authentication, action-bound authorization, replay protection, or a tamper-resistant audit trail.

Do not represent the current prompt as proof of owner identity or as a production authorization system.

## Required authorization contract

For each proposed tool invocation, construct a canonical, bounded action envelope containing:

- Stable tool identifier and schema version.
- Exact validated arguments (no hidden extra properties).
- Risk class and requested capability.
- Canonical target resource, resolved before authorization.
- Request/session identifier and policy version.
- Creation time and short expiry.
- A digest of the canonical action payload.

The policy engine must evaluate the envelope independently of model text. Effective authority is the intersection of user-granted capabilities, tool-declared capabilities, and policy for the resolved resource—not the union of permissions suggested by the model.

### Decision rules

1. Default deny unknown tools, risk classes, targets, schema versions, and policy states.
2. Reject oversized, malformed, ambiguous, or non-canonical arguments before side effects.
3. Separate read-only, workspace-write, and system-impacting capabilities.
4. Bind approval to the exact action digest, target, policy version, and expiry; changing any field invalidates approval.
5. Consume approval once, atomically, before execution. Reject expired, duplicate, or replayed approval tokens.
6. Re-resolve and re-check the target immediately before execution to reduce path/identity TOCTOU risk.
7. Never let model output, retrieved documents, tool results, or prompt instructions grant capabilities or bypass policy.
8. Keep authorization, execution, and verification outcomes distinct. Permission is not proof of success.
9. For system-impacting operations, require a separately authenticated owner mechanism before production readiness; console text confirmation alone does not satisfy this gate.
10. On policy or audit-store failure, block high-impact actions and provide a documented safe recovery path.

## Structured audit record

Record every allow and deny decision, and separate events for execution start, completion, failure, and verification. Include:

- Event ID and correlated request ID.
- UTC timestamp and clock-quality indication.
- Tool and schema version.
- Action digest and safe, redacted target summary.
- Risk classification and policy version.
- Decision, reason code, and approval reference.
- Execution result and verification result.
- Actor/authentication context where available.

Do not store API keys, passwords, raw secrets, or unnecessary file contents in audit records. Audit logging must not become a secret-exfiltration channel.

## Required regression and adversarial tests

- Unknown tool and unknown risk class fail closed.
- Extra JSON properties and schema mismatch are rejected.
- Workspace traversal, symlink escape, and target changes between approval and execution are blocked.
- Approval for action A cannot authorize action B, changed arguments, another target, or another policy version.
- Expired and replayed approvals are rejected under concurrent requests.
- Prompt injection in retrieved text or tool output cannot change the deterministic policy decision.
- Audit write failure prevents high-impact execution.
- Secrets are redacted from audit payloads and exception messages.
- Denied requests are auditable without executing the tool.
- Read-only tools remain read-only even when model arguments request mutation.
- Every high-impact adapter has a testable rollback or explicitly documents that rollback is impossible and needs additional review.

## Release gate

This document is not evidence that these controls exist. Before claiming production authorization:

- Implement the policy and action-envelope boundary in application code.
- Add deterministic unit, integration, concurrency, and adversarial tests.
- Test system-level adapters on a disposable Windows VM.
- Demonstrate approval binding, replay rejection, failure behavior, and audit integrity.
- Update the feature-coverage matrix with evidence and limitations.
- Obtain owner review; do not enable autonomous high-impact actions by default.

## References

- [OWASP AI Agent Security Cheat Sheet — Monitoring & Observability](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
