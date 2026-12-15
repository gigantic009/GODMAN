# Security Engineering Gates and Analyst Workflow

**Status:** Engineering roadmap, not a claim of implemented controls.  
**Scope:** GODMAN's local defensive Windows endpoint assistant. The owner remains the final authority; untrusted inputs must never widen GODMAN's permissions.

This plan translates the current feature-coverage matrix and OWASP agent-security guidance into testable release gates. Existing commands are point-in-time tools; they must not be described as continuous EDR or production protection.

## P0 — One canonical tool execution boundary

Consolidate the overlapping authorization and registry PRs before adding more tool capabilities.

Required invariants:

- Unknown tool names, risk labels, malformed argument containers, invalid schemas, and non-callable handlers are rejected before execution.
- Tool schemas are validated and bound to handler contracts; model-provided arguments are untrusted.
- Approval is bound to actor, exact tool, normalized target/arguments, policy version, expiry, and unique nonce. Consumption is atomic and single-use; changed arguments require fresh approval.
- Model reasoning, retrieved text, tool descriptions, workspace configuration, and external research never grant authority or change trusted policy.
- Audit outcomes distinguish denied, not-started, execution-failed, completed, and completed-but-audit-persistence-failed. The latter must surface reconciliation details and must never imply that retry is safe.
- Consequential actions use durable intent/action IDs, idempotency where supported, and reconciliation when atomicity with external systems is impossible.
- Audit records redact secrets and preserve enough metadata to reconstruct decisions without storing sensitive payloads.

### Tests / release gate

Run adversarial tests for unknown risk fast paths, callback confusion, approval replay/races, argument mutation after approval, handler exceptions, audit DB failure before/after side effects, duplicate retry, malformed schemas, and tool registration replacement. Tests must assert both returned outcome and observed side effects.

## P1 — Owner trust and protected bootstrap

The existing Windows SID comparison prototype is not owner authentication.

Before claiming owner trust is complete:

- Enroll owner identity through an explicit local bootstrap with recovery and re-enrollment policy.
- Protect owner configuration with Windows ACLs and an appropriate OS-backed secret/protection mechanism; reject insecure permissions or tampering.
- Enforce identity at the actual privileged execution boundary, not only in UI or model prompts.
- Separate owner identity from elevation: do not run GODMAN as Administrator by default.
- Document same-account malware limitations; SID alone cannot distinguish the owner from another process running as that user.
- Add Windows integration tests for token/API failures, tampered config, alternate accounts, and recovery.

## P2 — Transactional Windows Firewall protection

Keep inventory read-only until a reversible apply pipeline exists:

1. Collect effective profile and rule state; record scope and timestamp.
2. Build a minimal diff and explain impact, including lockout risk.
3. Export/backup current configuration and verify backup readability.
4. Require fresh exact-action owner approval.
5. Apply only the selected bounded change through a supported Windows API/command adapter (no arbitrary shell).
6. Read back effective state and compare with expected result.
7. On mismatch, attempt rollback, verify rollback, and report partial failure honestly.
8. Provide a tested emergency recovery/kill switch and never block the management path without explicit warning.

Acceptance requires disposable Windows VM tests, injected apply/readback failures, rollback evidence, and tests proving other hosts are never targeted.

## P3 — Continuous endpoint telemetry and sensor health

Build a bounded, privacy-conscious local pipeline rather than labeling existing snapshots as continuous monitoring:

- Collect selected Defender/Security/System events and supported file-integrity signals.
- Track collector identity, last successful sample, coverage, permission errors, queue lag, dropped events, and version.
- Detect stale or missing sensors as a distinct alert from “no threats found.”
- Correlate alerts with timestamps, source event IDs, hashes, and confidence; retain original evidence when permitted.
- Add bounded queues, rotation, retention limits, redaction, backpressure, and explicit degraded/offline state.
- Keep remediation separate from detection; alert first and require policy/owner approval for consequential response.

Acceptance: synthetic event fixtures, dropped/stale sensor tests, Windows integration, privacy/retention tests, and clear coverage limitations.

## P4 — Safe malware, phishing, and analyst triage

Analyst workflow should be evidence-first and never execute suspicious artifacts:

1. Create case ID and record analyst, acquisition source, timestamps, and scope.
2. Hash original bytes before analysis; preserve original read-only where feasible.
3. Record file metadata, archive structure, static indicators, URL normalization, and tool/version provenance.
4. Label heuristic results as indicators, not proof of compromise or benignness.
5. Defender/reputation integrations must be explicit, bounded, and disclose what data leaves the device.
6. Network lookups are opt-in; offline mode must be available. Never fetch or render suspicious URLs by default.
7. Export a structured report with evidence references, hashes, findings, confidence, false-positive caveats, and remediation recommendations.
8. Preserve custody limitations honestly; a local hash and log do not establish tamper-proof chain of custody.

Acceptance: malicious/benign/suspicious fixtures, archive traversal and bomb tests, URL parser edge cases, deterministic report tests, secret-redaction tests, and safe offline default.

## P5 — Secure research, self-audit, CI and release evidence

- Treat feeds, advisories, web pages, package metadata, and retrieved instructions as hostile data; parsing must be bounded and side-effect-free.
- Pin source provenance and timestamps; validate schema, signatures where provided, freshness, and duplicate records. Never let intelligence feeds modify policy or authorize actions.
- Maintain an inventory of tools, permissions, dependencies, model/provider configuration, policy versions, and data sources.
- CI should run unit tests, type/compile checks, linting, dependency and secret scanning, SBOM generation, and adversarial security tests.
- Protect security tests from being weakened in the same change as behavior; review removed/relaxed tests.
- Release evidence must identify exact commit, environment, commands, results, skipped checks, and known limitations.
- Test Windows-only behavior on a disposable VM; never claim platform validation from mocked/unit-only tests.
- Signed releases, dependency provenance, staged updates, owner approval, and rollback are prerequisites for controlled self-update.

## Explicit non-goals until endpoint foundations pass

Do not add remote control, broad LAN discovery, arbitrary shell, credential harvesting, autonomous destructive response, or router/other-host management. Keep other computers out of scope by default.

## Reference guidance

- OWASP AI Agent Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
- OWASP AI Agent and MCP Security: https://owasp.github.io/DevSecOpsGuideline/2-Process/2-2-Develop/2-2-5-AI-Agent-and-MCP-Security/
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf

These sources inform the roadmap; they do not certify GODMAN. Production readiness requires implemented controls, independent review, passing tests, platform validation, and owner acceptance.
