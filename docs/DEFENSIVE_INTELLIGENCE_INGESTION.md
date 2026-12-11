# Defensive Intelligence Ingestion and Detection-Rule Lifecycle

**Status:** Proposed design and acceptance criteria; not an implemented feed collector or detection engine.

## Goal

Give GODMAN a safe, explainable way to consume defensive threat intelligence and detection content without letting remote content become executable authority. Intelligence can inform triage; it must never independently authorize endpoint changes, shell execution, containment, or policy edits.

## Trust boundaries

Treat every feed response, STIX object, Sigma rule, advisory, URL, attachment, and model-generated summary as untrusted input—even when retrieved over TLS from a normally reputable provider.

Separate these roles:

1. **Transport** retrieves bounded bytes from explicitly configured sources.
2. **Parser** validates format and schema without executing embedded content.
3. **Normalizer** creates a versioned internal record while retaining original source identifiers and timestamps.
4. **Verifier** checks available signatures, hashes, source identity, and provenance; absence of a signature must be recorded, not silently treated as verified.
5. **Review and policy** decides whether an item may be enabled for detection. Feed content cannot alter authorization policy.
6. **Detection** evaluates validated rules against bounded, locally collected evidence.
7. **Analyst output** presents match rationale, rule/source references, false-positive notes, data freshness, and confidence limitations.

## Safe ingestion requirements

- Use an explicit source allowlist; no model-selected arbitrary URL fetching.
- Enforce connection/read timeouts, byte caps, record-count caps, pagination limits, and rate limits.
- Reject or safely handle redirects to unapproved hosts; prevent loopback, link-local, private-network, and metadata-service access in any future fetch service.
- Require HTTPS for remote feeds and validate certificates normally; do not disable TLS verification to make a source work.
- Parse JSON/STIX and YAML/Sigma with safe parsers; never use YAML object constructors, eval, dynamic imports, shell, or template execution.
- Bound nesting, string length, object count, regex complexity, and total CPU/memory consumption.
- Preserve original bytes or a content digest, source URL/identifier, retrieval time, publisher time, parser version, and validation outcome.
- Keep retrieval time distinct from publication time and rule effective time.
- Record withdrawn, expired, superseded, malformed, and stale items explicitly.
- Deduplicate by stable source identity and content digest; avoid destructive replacement when source revisions conflict.
- Treat indicators as context, not proof: IPs/domains/hashes can be shared infrastructure, stale, benign, or manipulated.
- Never submit local telemetry, file contents, credentials, or private indicators to a public feed without explicit owner authorization.

## Detection rule lifecycle

A candidate rule must pass all of these gates before being enabled:

1. Schema validation and source/provenance checks.
2. Static safety checks and resource-bound validation.
3. A deterministic positive fixture demonstrating the intended match.
4. Negative fixtures covering benign lookalikes and common false positives.
5. Regression fixtures for previously fixed detections.
6. Performance/resource test against maximum supported input.
7. Analyst-readable rationale, severity rationale, required telemetry, and known blind spots.
8. Review and explicit enablement recorded in a local change log.

Rules should be versioned and staged. Updates must not silently replace an enabled rule. Support disable/rollback to a previously reviewed version. A failed parser, missing dependency, or stale feed must not be reported as “no threats found.”

## Sigma interoperability

Sigma is a useful vendor-neutral rule representation for log-based detections. GODMAN should initially support a deliberately small, documented subset rather than claiming complete Sigma compatibility.

For each supported construct:
- define exact field mapping to GODMAN's normalized event schema;
- reject unsupported modifiers and ambiguous semantics;
- validate rule metadata and identifiers;
- compile to deterministic internal predicates (never arbitrary code);
- test the same rule against portable JSON fixtures;
- report unsupported rules with a reason instead of silently weakening them.

External Sigma repositories may be used as research/input sources, but imported rules remain untrusted candidates and require local validation, testing, review, and licensing/provenance checks.

## CISA AIS / STIX / TAXII integration path

CISA Automated Indicator Sharing provides machine-readable cyber threat indicator and defensive-measure sharing, including TAXII 2.1 capability documentation. A future connector should:

- be opt-in and use owner-configured credentials/secrets only;
- restrict collections and objects to a configured purpose;
- validate STIX object types, references, timestamps, markings, and size bounds;
- retain source and object IDs plus retrieval/validation metadata;
- avoid treating indicator presence as an automatic block/containment instruction;
- support feed freshness, pagination checkpointing, deduplication, and safe backoff;
- allow an offline fixture mode so parsing and detection tests do not depend on live feeds.

No TAXII connector, feed ingestion, signature verification, Sigma compiler, or live detection-rule update is implemented by this document.

## Analyst-facing output

Every intelligence-informed result should distinguish:
- observed local evidence;
- matched rule or indicator;
- source attribution and provenance level;
- data/rule freshness;
- confidence and severity (separate dimensions);
- benign alternatives / false-positive caveats;
- required telemetry and missing visibility;
- suggested safe next steps;
- whether any action was merely recommended, approved, attempted, or independently verified.

Do not label a system clean because a feed is empty, stale, unreachable, or unsupported.

## Security and acceptance tests for a future implementation

- malformed JSON/STIX/YAML, deeply nested records, oversized fields and record floods are rejected within configured bounds;
- parser inputs cannot trigger code execution or network access;
- redirect, SSRF, DNS rebinding and unapproved destination cases are blocked by fetch-layer policy;
- stale, withdrawn, expired, duplicate and conflicting records have deterministic outcomes;
- missing signatures/provenance remain visibly unverified;
- a malicious or compromised feed cannot change tool permissions, action policy, owner identity, or update channels;
- rule positive, negative, regression and resource fixtures run offline in CI;
- unsupported Sigma syntax fails closed with a useful diagnostic;
- feed outage, parser failure, and missing telemetry produce visibility-limited/unknown states, not clean verdicts;
- rule rollback restores the exact prior reviewed version and preserves audit history;
- no live endpoint enforcement is tested outside an explicitly authorized disposable Windows lab.

## Implementation sequence

1. Define internal intelligence and rule schemas plus source/provenance fields.
2. Add offline fixture loader and bounded parser tests.
3. Implement one static, pinned source adapter with strict limits.
4. Add freshness, deduplication, withdrawal, and version/rollback semantics.
5. Implement a small Sigma subset over normalized local events.
6. Add analyst output and audit records.
7. Add opt-in CISA AIS/TAXII connector only after secret handling and network egress policy are reviewed.
8. Keep automatic enforcement out of scope until independent action authorization, owner identity, rollback, and Windows integration tests are demonstrated.

## References

- CISA Automated Indicator Sharing: https://www.cisa.gov/topics/cyber-threats-and-advisories/information-sharing/automated-indicator-sharing-ais
- CISA AIS TAXII 2.1 capability documents: https://www.cisa.gov/topics/cyber-threats-and-advisories/information-sharing/automated-indicator-sharing-ais/20-documents-more-information
- SigmaHQ rule repository: https://github.com/SigmaHQ/sigma
- Sigma rule format documentation: https://sigmahq.io/docs/basics/rules.html
- OASIS STIX 2.1: https://docs.oasis-open.org/cti/stix/v2.1/
- OASIS TAXII 2.1: https://docs.oasis-open.org/cti/taxii/v2.1/

## Scope and honesty

This document is a design proposal. It does not claim that GODMAN currently ingests threat feeds, validates signed intelligence, compiles Sigma rules, continuously monitors endpoints, or performs automated containment. Those capabilities require code, tests, platform validation, and explicit owner approval.
