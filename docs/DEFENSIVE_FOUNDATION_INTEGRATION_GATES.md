# Defensive Foundation Integration and Release Gates

**Status: integration plan and acceptance contract. This document does not claim that the end-to-end pipeline, continuous sensors, or remediation are implemented.**

This plan coordinates GODMAN's merged offline foundations with the remaining defensive core and prevents independent modules from being mistaken for a production security product.

## Existing foundation boundaries

- **Defensive knowledge/playbooks:** local defensive guidance corpus and lookup. Knowledge freshness, source licensing, authenticity, and automatic ingestion/promotion are separate concerns; no playbook text is executable authority.
- **Offline playbook engine:** bounded retrieval and structured guidance. It does not run remediation or establish that a recommendation is applicable to a live host.
- **Analyst CLI:** offline input/output interface. Caller-provided records remain untrusted; a successful parse is not source authentication.
- **Evidence triage/reporting:** deterministic heuristic prioritization. Labels and scores are not proof of compromise, CVSS, calibrated probabilities, or independent evidence verification.
- **Event correlation:** bounded host-scoped heuristic grouping. Correlation is an investigative lead, not a causal attribution or confirmed incident.
- **Defensive core (PR #1):** central default-deny policy, normalized events, evidence-linked findings, serialized processing, adapter contracts, bounded storage, and approval boundary. This branch remains unmerged and must be reconciled with current main before being treated as integrated.

## Integration sequence

1. **Reconcile APIs:** use one normalized event and evidence-reference model; avoid duplicate event buses, severity enums, trust labels, and CLI serializers. Record schema versions and migration behavior.
2. **Wire one offline path:** fixture events -> normalization/validation -> correlation -> finding/evidence references -> triage -> playbook lookup -> machine-readable analyst report. No live host collection or actions in this first integration.
3. **Preserve provenance:** every finding links to input event IDs and rule/version; distinguish observed fields, caller assertions, enrichment, inference, and analyst decisions. Missing evidence must remain visible.
4. **Enforce policy out-of-band:** playbook output and model text cannot grant permissions. The application policy checks action, target, scope, normalized arguments, owner approval, expiry, and replay state immediately before any future side effect.
5. **Bound resource use:** set explicit event, report, payload, time-window, CPU, memory, output and storage-retention caps. Reject or summarize excess input without silently truncating identity fields.
6. **Add recovery semantics:** idempotent ingestion, safe duplicate handling, transaction boundaries, corrupted-store behavior, interrupted run recovery, and export failure tests.
7. **Promote only after evidence:** branch review, exact-head CI, deterministic fixture replay, security regression tests, and controlled platform integration must pass before changing status from implemented-limited to verified.

## Minimum test gates

### Contract and data safety
- Invalid schema, missing required fields, oversized strings/records, deep nesting, malformed timestamps, integer conversion limits, and Unicode output.
- Caller mutation after validation cannot alter dispatched arguments or stored event payloads.
- Distinct host/source/event identities never collapse due to truncation or loose normalization.
- Duplicate IDs, out-of-order timestamps, timezone normalization, empty inputs, and maximum-cap inputs behave deterministically.
- Untrusted event descriptions and playbook content are treated as data, never as agent/system instructions.

### Correlation and triage
- Positive fixtures for intended rule patterns and negative/benign near-miss fixtures.
- Host isolation and evidence-reference integrity.
- Confidence/severity labels are explainable and do not overclaim certainty.
- Dense repetitive events remain within a measured work budget; no repeated quadratic rescanning.
- Findings always state key telemetry gaps and heuristic limitations where relevant.

### Policy and future actions
- Default deny for unknown tools, targets, capabilities, and action types.
- Approval is bound to exact normalized action and target; changed arguments invalidate approval.
- Expired, replayed, missing, or mismatched approval is denied and auditable.
- Read-only paths cannot be promoted into write scope by model or caller metadata.
- High-impact changes require preview, narrow scope, backup, verification and tested rollback.
- No test uses an uncontrolled third-party target; use synthetic fixtures, owned endpoints, or isolated labs.

### Operational readiness
- Exact PR-head CI on supported Python versions; report test counts and failures.
- Windows integration tests on a disposable VM for Windows-specific collectors or enforcement.
- Permission-denied, unavailable sensor, stale source, partial telemetry, disk-full, interrupted update, and rollback scenarios.
- Dependency pinning, vulnerability review, SBOM/provenance for release artifacts, signed update verification, and protected audit storage before release claims.

## Roadmap after offline integration

1. Read-only sensor health and scheduled collection with explicit opt-in, retention, and privacy boundaries.
2. Windows file-integrity and security-event monitoring using existing OS facilities; measure coverage and dropped events.
3. Defender-backed malware workflows with quarantine/scan boundaries; no execution of suspect files and no unsupported claims of malware detection.
4. Vulnerability inventory and CISA KEV/vendor advisory matching with source freshness and applicability checks.
5. Firewall posture proposal, diff, backup, dry-run, narrow owner approval, apply/read-back and rollback—first on a disposable VM.
6. Safe threat research ingestion: fetch into quarantine, sanitize/parse, preserve source and license, test candidate rules against benign/malicious fixtures, human-review promotion.
7. Analyst case bundle, reproducible timeline, exportable evidence references, telemetry gaps, and auditable decisions.
8. Only later: remote monitoring/access, passive network sensor integrations, adaptive network response, and controlled self-improvement. Remote control and self-updates require owner identity, MFA, signed artifacts, independent policy, recovery path, and explicit approval gates.

## Release language

Use **implemented** for code present, **verified** only for the exact tested revision and scope, **proposed/designed** for architecture, **blocked** for a concrete dependency, and **merged** only after repository state confirms merge.

A green offline unit-test matrix does not prove platform integration, continuous monitoring, prevention efficacy, or production readiness.
