# Defensive Detection Engineering Lifecycle

This document defines a practical path from a security hypothesis to a reviewed,
testable, and safely operated GODMAN detection. It is a design contract, not a
claim that a production detection engine or replay harness already exists.

## Detection record

Every future detection should carry:

- A stable identifier and revision, title, owner, and lifecycle status.
- The behavior it is intended to identify and the required telemetry source/schema.
- A deterministic rule definition; model-generated text is never executable rule logic.
- Severity rationale, ATT&CK mapping where justified, and known benign lookalikes.
- Required fields, time bounds, grouping keys, and explicit handling of missing data.
- Evidence fields retained, data minimization rules, and a human-readable explanation.
- Positive fixtures, negative/near-miss fixtures, expected result, and fixture provenance.
- Validation date, tested engine version, known limitations, and review/expiry date.

Statuses should be explicit: draft, experimental, validated, staged, active, deprecated.
A rule must not be promoted to active solely because its syntax parses or an LLM
claims it is effective.

## Validation lifecycle

1. **Define the hypothesis.** Name the defensive use case, adversary behavior or risk,
   required visibility, likely benign explanations, and expected analyst action.
2. **Validate the input contract.** Reject malformed records safely; distinguish absent,
   invalid, stale, and explicitly empty fields. Never invent an entity identity.
3. **Lint and compile.** Check schema, identifier uniqueness, supported operators,
   resource bounds, and rule-version compatibility before evaluation.
4. **Replay fixtures.** Verify that representative positive samples match and negative
   and near-miss samples do not. Include boundary timestamps, duplicates, out-of-order
   events, missing identity, malformed payloads, and cross-host isolation.
5. **Review blind spots.** Document missing log sources, collection gaps, parser drift,
   evasion assumptions, and privacy/retention implications.
6. **Stage before activation.** Run in offline replay or a non-alerting shadow mode;
   review hit volume and benign matches before enabling analyst alerts.
7. **Monitor and tune.** Track match counts, data-source health, false-positive feedback,
   rule age, execution cost, and schema drift. Tuning must preserve protected positive
   fixtures and be peer reviewed.
8. **Retire safely.** Deprecate stale or unsupported rules with a reason and replacement
   where available; keep revision history so investigations remain reproducible.

## Finding semantics

A finding should keep separate values for:

- **Severity:** impact if the behavior is real.
- **Confidence:** strength of the evidence supporting this specific hypothesis.
- **Coverage:** whether the required telemetry was available and sufficiently fresh.
- **Source health:** healthy, degraded, unavailable, or unknown.
- **Disposition:** observed, needs-review, suppressed-with-reason, or resolved.

These values must not be collapsed into one unexplained score. Missing telemetry is
not evidence of benign behavior. A quiet host with unavailable event collection must
be reported as a visibility gap, not as clean.

## Minimum CI gates for a detection change

- Schema and rule lint succeed.
- Positive and negative fixtures have their expected outcomes.
- Deterministic replay produces stable findings and evidence ordering.
- Host/entity isolation and time-window boundaries are tested.
- Malformed and oversized inputs fail safely within configured limits.
- Evidence output contains only allow-listed fields and no secrets or raw unnecessary
  payloads.
- Rule documentation includes assumptions, blind spots, and analyst guidance.
- Any change in fixture outcome is reviewed explicitly rather than silently updated.

CI should use synthetic or sanitized fixtures; it must not download live malware,
execute adversary simulations, query customer telemetry, or perform network scans as
an implicit side effect.

## Safe AI assistance boundary

An LLM may summarize validated findings, explain rule intent, suggest investigative
questions, or draft a candidate rule for review. It must not silently alter detection
thresholds, suppress evidence, grant permissions, approve its own actions, or trigger
containment. Rule execution and authorization remain deterministic. Any system-changing
response requires explicit policy checks, a human approval bound to the exact action
and target, audit logging, and a documented rollback path.

## Implementation sequence

1. Normalize and version the event schema; preserve source, timestamp, and stable entity
   identity without guessing.
2. Implement deterministic rule validation and bounded offline replay.
3. Add fixture manifests, positive/negative tests, and explainable match traces.
4. Connect validated findings to telemetry-health gates and evidence triage.
5. Add analyst case timelines and report export with evidence hashes.
6. Only after isolated platform validation, add opt-in native collection and staged
   response playbooks.

The current repository contains defensive heuristics and a roadmap; this lifecycle
specification alone does not implement or validate these future capabilities.
