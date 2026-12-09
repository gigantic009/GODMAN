# Telemetry Trust and Visibility Contract

Status: engineering contract / acceptance criteria. This document does not claim that GODMAN currently collects, authenticates, or continuously monitors telemetry.

## Purpose

Telemetry health is a statement about the visibility pipeline, not a threat verdict. A healthy source can miss an attack; a silent or broken source cannot support a clean assessment. Keep these dimensions independent in analyst output:

- **Detection result:** findings produced from the evidence actually received.
- **Visibility result:** whether expected sources are present, timely, schema-valid, and delivering.
- **Evidence trust:** whether records have validated provenance, integrity, and an attributable collector.
- **Assessment confidence:** bounded explanation of what the available evidence supports; never equate no findings with proof of safety.

## Required source-health states

| State | Meaning | Analyst handling |
|---|---|---|
| healthy | Supplied observation is within its configured freshness bound and passes declared checks | Report only the checks that passed; do not infer absence of threats |
| stale | Observation exceeds the freshness bound | Flag visibility gap and affected detections |
| missing | No observation was supplied for an expected source | Treat dependent coverage as unknown or insufficient |
| degraded | Collection error, schema failure, or known delivery impairment | Surface reason and avoid silently dropping source |
| unknown | Malformed, future-dated, ambiguous, or untrusted metadata | Do not promote to healthy; request verification |

These states describe metadata supplied to the assessment. They are not proof that a sensor exists, is authentic, or is delivering all events.

## Report invariants

1. Empty findings plus missing/degraded/stale sources must not be described as a clean security assessment.
2. Empty findings plus healthy sources must not be described as proof of no threats.
3. Every visibility gap should identify the source and, where known, the detection coverage it weakens.
4. Invalid timestamps, source IDs, schemas, and configuration must fail closed to unknown/degraded or raise a documented validation error.
5. Future timestamps must never count as fresh.
6. Freshness thresholds must have explicit units, bounds, and boundary semantics.
7. Reports should be deterministic for equivalent input records, including list and one-shot iterable inputs.
8. Collection errors must be summarized safely; avoid embedding secrets, raw credentials, or unbounded exception text.
9. A caller-supplied `verified` flag is not authenticated provenance. Authentication must derive from a trusted mechanism and be represented separately.
10. No telemetry assessment may trigger remediation by itself. Response requires a separate deterministic policy decision and, for consequential actions, owner approval.

## Regression scenarios

- Fresh event at the exact maximum age is healthy; one second beyond is stale.
- Offset-aware timestamp is normalized to UTC before comparison.
- Naive timestamp behavior is explicit and stable (currently treated as UTC by the test contract).
- Invalid/future timestamp is unknown.
- Empty, whitespace, over-limit, or non-string source identifier is unknown/rejected.
- Boolean, float, numeric-string, zero, and over-limit freshness configuration is rejected.
- Collection error and schema failure are degraded.
- Missing expected source with zero findings yields insufficient visibility, not clean.
- Healthy source with zero findings yields no security verdict.
- Equivalent list and one-shot generator inputs produce deterministic reports.
- Oversized source collections are rejected within a documented bound.

## Production integration gates

Before connecting real Windows event collectors or third-party SIEMs:

- Authenticate collector identity and protect credentials with OS-supported secret storage.
- Validate event schema and provenance at the ingestion boundary.
- Record source clock quality and ingestion time separately from event time.
- Detect dropped events, queue saturation, export failure, and collector restarts—not just last-event freshness.
- Map source health to detection-rule coverage and explicitly mark weakened rules.
- Protect audit records against unauthorized alteration and define retention/privacy limits.
- Test on a disposable Windows VM with known synthetic events, collector failure, access denial, clock skew, restart, and recovery.
- Demonstrate alert delivery, safe shutdown, and rollback before enabling response automation.

## Research references

- OpenTelemetry Collector troubleshooting: https://opentelemetry.io/docs/collector/troubleshooting/
- OpenTelemetry Collector internal telemetry: https://opentelemetry.io/docs/collector/internal-telemetry/
- NIST Cybersecurity Framework 2.0: https://www.nist.gov/cyberframework
- Wazuh agent capabilities and endpoint monitoring: https://documentation.wazuh.com/current/getting-started/components/wazuh-agent.html
- CISA incident and vulnerability response playbooks: https://www.cisa.gov/sites/default/files/publications/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf

Research links are design inputs, not proof of product compatibility or a security certification. Recheck upstream documentation before implementation.
