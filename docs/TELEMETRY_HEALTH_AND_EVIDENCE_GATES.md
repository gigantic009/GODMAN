# Telemetry Health and Detection Evidence Gates

## Purpose

A defensive assistant must distinguish "no suspicious activity observed" from "the required telemetry was unavailable." Detection confidence is not meaningful without recording collection coverage and data quality. This document defines an implementation-ready contract for GODMAN's next telemetry integration increment.

## Principles

- **Fail visibly, not silently:** source errors, gaps, clock skew, parse failures and queue drops become health observations.
- **No green-by-default:** missing sources are `unknown`, never `healthy` or `clean`.
- **Evidence before conclusions:** every detection references immutable event identifiers and the rule version that matched.
- **Separate axes:** finding severity, confidence, telemetry coverage and collection health are separate values; never collapse them into one score.
- **Privacy minimization:** health records contain source identifiers, bounded counters, timestamps and error classes—not full raw logs, secrets or command-line content by default.
- **No autonomous remediation:** health findings can recommend actions; system changes and containment require deterministic policy authorization and explicit owner approval.

## Source health record

Each adapter should emit a versioned health record with:

- stable source ID and adapter/version;
- state: `healthy`, `degraded`, `unavailable`, or `unknown`;
- observation interval in UTC and last successful event timestamp;
- received, parsed, rejected, deduplicated and dropped counts;
- bounded error categories (not arbitrary exception dumps);
- clock-skew estimate and schema-version distribution;
- configured collection scope and explicit exclusions;
- freshness threshold, source criticality and health-check provenance.

Validate types, ranges, timestamps and enum values at ingestion. Reject unknown fields where records cross a trust boundary. Bound counters, record size, retention and per-source error rate.

## Coverage-aware finding contract

A finding should carry:

- detection rule ID/version and stable finding ID;
- referenced evidence event IDs and source IDs;
- observed facts, inference and analyst hypothesis in separate fields;
- severity and confidence as independently defined values;
- required telemetry sources and their health state during the detection window;
- coverage caveats, missing sources and known blind spots;
- first/last observed timestamps, deduplication key and review status;
- reproducible rule/engine version and test fixture reference when applicable.

Do not report a host as "clean" merely because no finding was emitted. Report a bounded statement such as "no matching rule observed in available telemetry for interval X; sources A/B healthy, source C unavailable."

## Alert quality and promotion gates

Before enabling a rule for routine alerting, provide:

1. Positive fixtures that match and negative/benign fixtures that do not.
2. Malformed, missing-field, duplicate, out-of-order and boundary-time fixtures.
3. A documented required-source list and telemetry blind-spot statement.
4. Evidence references and deterministic explanation assertions.
5. Measured false-positive rate on a documented benign corpus and recall on a labeled synthetic corpus; state corpus limits.
6. Resource and latency limits, with oversized input and failure-path tests.
7. A rule owner, version, review date, ATT&CK mapping when justified, and rollback path.

Fixture results are not proof of real-world detection efficacy. Label evidence levels honestly: authored, unit-tested, replay-tested, lab-validated, or production-observed. Never promote a rule solely because it passed synthetic tests.

## Safe degradation

- If a source fails, continue analyzing other available sources and attach an explicit coverage warning.
- If parsing fails, preserve only bounded metadata and a safe error class; do not silently reinterpret malformed records.
- If enrichment is offline or times out, retain the original finding and mark enrichment unavailable.
- If storage reaches quota, apply documented retention/rotation and emit a visible health alert; do not silently discard the newest evidence.
- If correlation exceeds configured limits, return a partial-result marker and counters rather than an unqualified complete report.

## Suggested implementation sequence

1. Add strict source-health schema and adapter health interface.
2. Emit health state from existing collectors and local event bus.
3. Add coverage metadata to correlation and triage outputs without changing existing scoring.
4. Build deterministic fixtures for source outages, stale telemetry, parser rejection and clock skew.
5. Add a dashboard/CLI health summary and exportable evidence manifest.
6. Add retention, quota, and recovery tests before enabling long-running collection.

## Research basis

- OWASP DevSecOps Incident Response and Detection Engineering: detection-as-code, positive/negative fixtures, replay and controlled validation.
- Wazuh documentation: modular collection, analysis, alerting, health and operational use cases.
- Sigma: portable, versioned, metadata-rich detection content.
- NIST SP 800-61 Rev. 3: incident response integrated with cybersecurity risk management.

This is a design and acceptance contract, not a claim that GODMAN currently implements telemetry health monitoring or production detection validation.
