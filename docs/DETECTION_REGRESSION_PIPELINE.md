# GODMAN Detection Regression Pipeline

Status: design and acceptance contract; not implemented by this document alone.

## Goal

Treat defensive detections as versioned code whose behavior is reproducible against synthetic fixtures. A green syntax check is not evidence that a detection is useful: tests must prove both expected matches and expected non-matches, and identify missing telemetry separately from a clean result.

## Fixture layout

Keep each detection self-contained and reviewable:

```text
detections/
  <stable-rule-id>/
    rule.yaml
    README.md
    fixtures/
      positive.jsonl
      negative.jsonl
    expected.json
```

Fixtures must be synthetic or explicitly sanitized, contain no secrets or live personal data, and state their schema/source assumptions. Include a near-miss negative case, not only unrelated benign records.

## Required rule metadata

- Stable ID, title, version, status, owner/reviewer, and last validation date.
- Required telemetry source, event type, fields, parser/schema version, and minimum collection health.
- Detection logic, severity rationale, confidence type, and analyst-facing explanation.
- Known false positives, exclusions, blind spots, and safe investigation steps.
- Fixture paths and expected match counts or matched event IDs.
- References to defensive documentation; no copied exploit payloads or instructions.

## CI gates

1. Parse rule and fixture data strictly; reject duplicate IDs, unknown fields, malformed timestamps, oversized records, and missing required metadata.
2. Validate the declared source/schema contract.
3. Run positive fixtures and require expected detections.
4. Run negative and near-miss fixtures and require no unexpected detections.
5. Compare output with the previous released rule version; report changed match sets and severity.
6. Emit deterministic JSON results with rule/version, test case, expected/actual, reason, and tool version.
7. Fail closed on missing fixtures or evaluator errors; never report a skipped test as passed.

## Runtime result semantics

Every evaluation should distinguish:

- `MATCH`: rule logic matched evidence.
- `NO_MATCH`: evaluated, healthy required telemetry present, no match.
- `INSUFFICIENT_TELEMETRY`: required source/fields absent or unhealthy.
- `INVALID_INPUT`: schema or validation failure.
- `EVALUATION_ERROR`: evaluator could not complete.

A missing log source must never be silently represented as a clean `NO_MATCH`. Detection confidence must not be conflated with evidence authenticity or incident severity.

## Safe rollout

- Offline fixture-only validation is the default.
- Live replay requires explicit dataset authorization, privacy controls, bounded resource use, and documented retention.
- New rules begin in report-only/staging mode; promotion requires review of true-positive context, false-positive volume, source health, and rollback path.
- Any automated response is a separate policy decision, requires owner approval for high-impact actions, and must be reversible where possible.

## Acceptance checklist

- [ ] Strict schema and metadata validation
- [ ] Positive, negative, and near-miss fixtures
- [ ] Deterministic replay and stable output
- [ ] Telemetry-health distinction from no-match
- [ ] Regression diff against prior version
- [ ] CI fails on missing/invalid tests
- [ ] Sanitized fixture policy and retention documented
- [ ] Analyst explanation, false positives, and blind spots documented
- [ ] Staged rollout, review, and rollback defined
- [ ] End-to-end tests on authorized disposable environment before production claims

## Research basis

This design follows detection-as-code and fixture-based regression practices documented by SigmaHQ and OWASP, and the evidence integrity/provenance recommendations in NIST SP 800-61 Rev. 3 (April 2025). It is a GODMAN-specific proposal, not a claim of compliance or production readiness.
