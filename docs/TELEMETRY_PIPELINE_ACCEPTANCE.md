# Telemetry Pipeline and Analyst Trust Acceptance Contract

Status: design/acceptance criteria. This document does not claim that GODMAN currently collects, authenticates, or exports live telemetry.

## Purpose

Keep sensor health, evidence integrity, detection outcomes, and agent activity auditability as separate claims. Silence must never be converted into a clean security verdict.

## Required source-health dimensions

A production collector integration should report these independently:

- **Identity and provenance:** source identity, collector build/config version, host or tenant scope, authenticated transport/identity result, and event origin.
- **Freshness:** last event time and last successful collection time; distinguish event-time delay from collection/export delay.
- **Completeness:** expected event rate or heartbeat, received count, sequence gaps where supported, dropped-event count, and explicit unknowns when no baseline exists.
- **Pipeline delivery:** queue depth/capacity, processing failures, exporter retries/errors, destination acknowledgement, and bounded lag measurements.
- **Schema and integrity:** schema version, validation outcome, payload size bounds, integrity/checkpoint status, and parse failures.
- **Coverage:** detection rules and investigation questions that depend on each source, with uncovered requirements surfaced in the case report.

Do not label a source healthy based solely on a recent caller-supplied timestamp. Until identity and delivery are verified, describe the result as metadata-based or unverified.

## Case-report semantics

Every report should separate:

1. Findings and their evidence references.
2. Source visibility/collection health.
3. Evidence trust and provenance level.
4. Detection coverage and known blind spots.
5. Agent/tool activity and authorization records.
6. Analyst conclusions and unresolved questions.

A zero-finding result is not a clean bill of health. If essential telemetry is missing, stale, degraded, unauthenticated, or delivery completeness is unknown, state that the investigation is incomplete or visibility-limited.

## Agent action audit

For each proposed or executed tool action, record a bounded structured event containing:

- Agent/run identifier and initiating principal.
- Tool/action name and validated target scope.
- Canonical argument digest (avoid storing secrets or unnecessary raw sensitive values).
- Policy version and decision (allow/deny/require approval).
- Approval reference, approver identity, expiry and one-time-use status where applicable.
- Start/end time, result category, failure reason, and linked evidence.
- Integrity-protection status and audit destination acknowledgement.

The agent must not be able to rewrite or erase its own authoritative audit trail. Audit delivery failure should be surfaced and should block high-impact actions when policy requires reliable logging.

## Safe degradation

- No source inventory: report **unknown coverage**, not zero risk.
- Collector unavailable: mark source **degraded** and show the last verified observation separately.
- Export destination unavailable: surface delivery failure and backlog/drop risk.
- Provenance unverifiable: preserve the record as untrusted evidence; do not silently upgrade it.
- Required audit sink unavailable: deny or pause consequential actions according to deterministic policy.
- Remediation: require scoped authorization, precondition checks, outcome verification, and a documented recovery/rollback path.

## Acceptance tests for a future collector integration

- Fresh source with authenticated identity and acknowledged delivery can be healthy.
- Fresh timestamp with failed export is not healthy end-to-end.
- Missing heartbeat and unknown expected rate produce an explicit coverage gap.
- Dropped events or sequence gaps degrade completeness.
- A source spoofing another source's identifier fails identity validation.
- Replayed or duplicate records are detected or explicitly accounted for.
- Invalid, future, timezone-ambiguous, and extreme timestamps never silently become healthy.
- Empty inventory yields unknown coverage and zero collected-source claims.
- Case report keeps threat findings, source health, evidence trust, and action audit separate.
- Audit-sink failure is visible and policy-gated for high-impact actions.
- Sensitive values are redacted; output and input sizes remain bounded.
- Synthetic fixtures validate behavior offline; live integration claims require separately documented environment tests.

## Research references

- OWASP, AI Agent Security Cheat Sheet — monitoring, structured audit records, tool-call outcomes and authorization metadata: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
- Cloud Security Alliance, Agentic Cybersecurity Implementation Guide — tamper-evident centralized audit, log completeness, and separation between agent write access and authoritative audit storage: https://labs.cloudsecurityalliance.org/agentic/agentic-cybersecurity-implementation-guide-v1/
- OpenTelemetry Collector troubleshooting — operational pipeline health and data-loss troubleshooting: https://opentelemetry.io/docs/collector/troubleshooting/

These references inform design; they do not certify GODMAN or establish production readiness.
