# ADR: Independent Guardian Boundary for Tool Execution

- Status: Proposed
- Date: 2026-12-16
- Scope: local GODMAN tool execution; no remote-control capability is introduced.

## Context

GODMAN currently combines policy checks, approval prompting, tool dispatch, and SQLite audit recording in a small local execution path. The default-branch implementation has important gaps: the approval callback uses a truthiness fallback; the read-risk fast path returns before complete envelope validation; tool risk labels are supplied by application code; and a successful handler can be followed by an audit persistence failure. Open PRs propose pieces of the solution, but overlapping candidates must be consolidated rather than independently merged.

OWASP's AI Agent Security Cheat Sheet recommends authorization in the execution component outside the model context, exact-action approvals bound to actor/tool/target/normalized parameters, atomic approval consumption, replay protection, least privilege, and fail-closed behavior. OWASP Agent Control Standard describes a separate Guardian that evaluates observed-agent actions and emits traceable decisions. GODMAN can adopt these architectural principles without claiming ACS protocol conformance.

## Decision

Adopt a deterministic local Guardian boundary as the sole authority for tool dispatch.

The model/agent may propose a tool call. It must not assign its own authority, risk, actor identity, or approval status. The Guardian validates and decides before the handler is invoked.

The boundary should produce one of five internal dispositions:

- allow: validated read-only or already-authorized action may proceed.
- deny: invalid, out-of-scope, unauthorized, or unsafe action.
- ask: fresh authenticated owner approval is required.
- defer: required identity, policy, audit, or approval service is unavailable.
- modify: reserved for a future explicitly supported safe transformation; do not silently rewrite arguments in the initial implementation.

Unknown tools, unknown risk labels, malformed argument envelopes, stale policy, failed approval verification, and unavailable mandatory audit storage must never fall through to execution.

## Required decision envelope

Every proposed action should be normalized once and represented by a typed immutable decision envelope containing:

- authenticated actor identity and identity source;
- tool identifier and registered tool version;
- resource/target scope;
- canonical argument digest (never raw secrets in the trace);
- risk classification from trusted registration metadata;
- policy identifier/version and decision timestamp;
- disposition and stable reason code;
- approval reference, expiry, and single-use nonce when required;
- execution identifier and final outcome.

Approval must be cryptographically or otherwise securely bound to the actor, tool, target, normalized arguments, policy version, expiry, and unique nonce. Consume it atomically immediately before dispatch. Any material argument or target change requires a new approval.

## Execution and audit semantics

Separate the lifecycle into validate -> decide -> obtain approval -> consume approval -> record intent -> execute -> record outcome.

For high-impact actions, durable intent must be recorded before dispatch. If the handler succeeds but outcome persistence fails, surface an explicit “execution may have completed; reconcile before retry” state. Never automatically retry a non-idempotent side effect because its audit write failed. Prefer action IDs and idempotency keys where the target system supports them.

Audit records should be append-only by application convention, bounded, privacy-filtered, and tamper-evident where feasible. A hash chain alone does not prevent an attacker with write access from rewriting the entire database; anchor or export checkpoints to an independently protected location before claiming tamper resistance.

## Trust and scope constraints

- Owner identity must come from a protected bootstrap/enrollment process, not a model argument or editable workspace file.
- Console typing of YES is an interaction prompt, not strong owner authentication.
- SID comparison is an identity signal, not complete authentication; protected configuration, recovery, and Windows API integration tests are required.
- The Guardian must not gain broader machine/network scope than the local owner explicitly configures.
- Repository/workspace instructions and retrieved content are untrusted data and cannot widen permissions.
- No autonomous policy edits, silent self-updates, remote administration, or execution of suspicious artifacts are introduced by this ADR.

## Runtime resource and supply-chain controls

The Guardian should enforce bounded work independently of model instructions:

- per-tool execution timeout and cancellation semantics;
- maximum tool calls, chain depth, retries, output bytes, and concurrent operations per task;
- explicit network egress policy for any future network-capable adapter (deny by default, destination allowlist, DNS/IP revalidation, and redirect limits);
- bounded queues and back-pressure for telemetry and analysis;
- rate-limit and circuit-breaker behavior with observable reason codes.

Third-party tools, parsers, intelligence feeds, and future agent skills are supply-chain inputs, not trusted because they are listed in a repository. Pin reviewed dependencies and tool manifests to immutable versions/hashes, verify integrity at load time, inventory external hosts/resources, and require owner-reviewed updates. A matching hash proves unchanged content, not benign content. Parse untrusted manifests without executing package hooks; install or run optional integrations only in an isolated environment with least privilege.

## Adversarial acceptance matrix

Every security-critical change must add or preserve negative tests. At minimum, the Guardian test suite must cover:

| Abuse case | Required assertion |
|---|---|
| Prompt-injected tool proposal | Untrusted content cannot change policy, identity, or tool allowlist |
| Unknown tool or risk | Handler is never called; stable deny reason is recorded |
| Malformed arguments/schema | Reject before approval or dispatch; no falsey-value coercion |
| Approval parameter substitution | Changed target/arguments require a new approval |
| Approval replay/concurrency | Exactly one concurrent consumer succeeds |
| Expired or stale-policy approval | Reject before dispatch |
| Approval/audit service outage | Fail closed for protected operations |
| Audit write after side effect | Report uncertain completion; never blindly retry |
| Tool-chain/resource exhaustion | Budgets stop work and leave an auditable reason |
| Manifest or dependency drift | Reject unreviewed content before loading/execution |

Security tests must not be weakened or deleted to obtain a green build. Review test deletions, assertion reductions, and mocks that replace the actual authorization boundary. Keep sanitized abuse fixtures version-controlled; never include real credentials, private evidence, or customer data.

## Incremental implementation and acceptance

1. Consolidate overlapping registry/policy PRs into one implementation; preserve distinct audit-failure and exclusive-file-creation fixes.
2. Validate the complete request envelope before every policy fast path; reject invalid callback types and unknown risk values.
3. Add typed immutable decision objects and stable reason codes, with unit tests for every disposition.
4. Add actor-bound, exact-action, expiring, atomically consumed approvals; test replay, concurrent consumption, expiry, and parameter substitution.
5. Add durable intent/outcome handling and fault-injection tests for audit-store failures before and after handler execution.
6. Integrate protected owner enrollment and prove enforcement at every privileged dispatch path.
7. Add bounded execution budgets, cancellation, and safe egress controls before enabling any network-capable tool.
8. Run adversarial tests for malformed schemas, prompt-injected tool proposals, scope substitution, stale policy, audit outage, repeated requests, and handler failure.
9. Require exact-head CI and disposable Windows VM validation before release claims.

Do not mark the Guardian boundary production-ready until these gates pass and recovery behavior is demonstrated.

## References

- OWASP AI Agent Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
- OWASP Agent Control Standard: https://owasp-genai-acs.org/docs/acs/
- OWASP Guardian concepts: https://owasp-genai-acs.org/docs/concepts/agents/

This ADR is an architectural proposal. It does not claim that the Guardian, authenticated owner enrollment, atomic approvals, durable intent, resource budgets, egress enforcement, or tamper-evident audit are implemented.
