# GODMAN Foundation Acceptance Gates

**Purpose:** prevent a feature from being called complete because a prototype, design, or isolated helper exists. These gates define evidence required before the four foundational defensive capabilities can be described as integrated or production-ready.

This document is an engineering checklist, not a claim that the requirements below are already met.

## Shared release gates

Every consequential capability must:

- Be invoked through one canonical execution boundary with trusted tool identity, explicit risk classification, validated parameters, authorization, and a recorded outcome.
- Fail closed when policy evaluation, approval validation, required evidence persistence, or configuration validation fails. If an action has already occurred, report the action outcome separately from audit failure; never misrepresent it as not executed.
- Have deterministic unit tests for malformed inputs, denial paths, exceptions, boundary conditions, and rollback/recovery.
- Have integration tests exercising the real registry, policy, approval, handler, and audit components together—not only isolated helper tests.
- Have CI evidence tied to the exact commit SHA, with dependency/security checks and no skipped critical tests.
- Document platform requirements, privileges, data collected, retention, limitations, and a safe disable/recovery procedure.
- Remain read-only by default. Any change to the host requires a preview, narrowly scoped approval, verification, and recovery plan.

## Foundation 1 — Owner trust and authority

**Acceptance evidence**

- Bind local owner authority to an OS identity (Windows SID for the initial Windows target), not a display name or model assertion.
- Secure bootstrap and recovery; secrets must not be stored in plaintext configuration or workspace files.
- Policy and trusted-owner configuration are outside agent-writable workspace scope; workspace content may narrow permissions but cannot grant new authority.
- Every privileged action checks owner identity, tool allowlist, risk, target scope, and action-specific approval at execution time.
- Approval binds actor, tool/version, target, canonical parameters, expiry, nonce, and policy version; one-time consumption is atomic and replay-tested.
- Invalid identity, expired/replayed approval, ambiguous target, and unavailable policy service all deny execution.
- A documented emergency stop and owner-only recovery path exist.

**Release tests:** forged owner metadata, wrong SID, expired grant, parameter mutation after approval, replay, concurrent consumption, altered policy, and recovery after interrupted bootstrap.

## Foundation 2 — Transactional Windows Firewall protection

**Acceptance evidence**

- Inventory is read-only and records collection time, host identity, scope, and incomplete/error states.
- Proposed changes produce a deterministic dry-run diff and explain lockout risk before approval.
- Export current firewall state to a protected recovery location and validate the backup before applying.
- Apply only an explicit allowlisted change set; never flush or broadly disable firewall policy as a shortcut.
- Read back and verify each intended change; report partial application honestly.
- Rollback is tested against apply failure, verification mismatch, process interruption, and pre-existing policy.
- Preserve remote-management and owner access safeguards; destructive or broad changes require step-up approval.
- No automatic blocking based solely on an LLM verdict or untrusted threat feed.

**Release tests:** Windows VM integration tests with disposable policies, backup corruption, partial apply, rollback failure, access-preservation checks, and non-admin denial.

## Foundation 3 — Continuous endpoint telemetry

**Acceptance evidence**

- Sensors collect only documented local security signals and run with least privilege.
- Events have stable schema, source, timestamp, host/session scope, sensor version, and collection-health metadata.
- Queue and storage are bounded; overload is visible and cannot silently drop data without a health event.
- Sensor heartbeat, permission failures, clock anomalies, and collector crashes produce explicit health status.
- Duplicate handling, event ordering, retention, redaction, and export are documented.
- Monitoring is passive by default; response actions are separate, policy-controlled workflows.
- Alerts are evidence-linked, explainable, and distinguish observation from confirmed compromise.

**Release tests:** malformed events, clock skew, disk-full behavior, sensor restart, dropped-event accounting, permission loss, burst traffic, and retention enforcement.

## Foundation 4 — Safe malware and phishing triage

**Acceptance evidence**

- Static inspection and reputation lookups do not execute, open, or extract suspicious content by default.
- Parsers are bounded by file size, archive depth, item count, time, and memory; path traversal and symlink escapes are rejected.
- External reputation providers are optional, credential-scoped, rate-limited, and clearly disclose data sent outside the host.
- Findings include evidence, source, timestamp, confidence, and limitations; heuristic suspicion is not presented as a malware verdict.
- Unknown or unsupported formats are reported as unknown—not clean.
- Detonation, quarantine, deletion, blocking, or remediation requires a separate approved workflow.
- Safe samples and fixtures contain no live credentials or personal data.

**Release tests:** archive bombs, nested archives, malformed files, polyglots, path traversal, suspicious URLs, redirect ambiguity, provider outage, false-positive fixtures, and unrecognized formats.

## Integration milestones

1. Consolidate duplicate policy and registry hardening proposals into one reviewed implementation; retain unique tests and close superseded proposals only after their coverage is preserved.
2. Connect exact-action approval to the real registry execution path and trusted owner identity.
3. Connect redaction, audit integrity, and anomaly triage to the actual audit storage and analyst workflow; document behavior when audit persistence fails.
4. Deliver firewall dry-run, protected backup, apply, read-back verification, and tested rollback on a disposable Windows VM.
5. Add continuous telemetry with sensor-health reporting and bounded event storage.
6. Complete safe triage with bounded parsers, clear evidence provenance, and offline-first behavior.
7. Run end-to-end abuse-case tests and exact-SHA CI; publish a capability matrix that links each status to code, tests, and validation evidence.

## Status vocabulary

- **Designed:** architecture or documentation only.
- **Prototype:** narrow code exists, integration or reliability gates missing.
- **Implemented (limited):** working feature with explicit scope/limitations.
- **Integrated:** canonical runtime path and end-to-end tests demonstrate the feature.
- **Validated:** exact commit has required CI and platform test evidence.
- **Production-ready:** validated deployment, threat model, operational controls, recovery, and maintenance evidence are reviewed.

Never promote a status without the corresponding evidence.