# Defensive Capability Reality Check — 2026-12-08

This document is based on the current `main` README, `docs/REQUESTED_FEATURE_COVERAGE.md`, and `docs/ROADMAP.md`. A checked roadmap item or architectural design is not proof of an operational, production-ready feature.

## Four foundational workstreams

| Workstream | Verified current state | Remaining engineering |
|---|---|---|
| Defensive knowledge and playbooks | Cybersecurity domain map, response policy, reference stack and research baseline are documented. | Curated executable playbooks with source/version/freshness metadata, applicability, prerequisites, safe steps, expected results and rollback guidance. |
| Offline playbook engine | A deterministic offline retrieval/execution engine is not established by the current main-branch README or coverage matrix. | Implement bounded, deterministic retrieval over reviewed local playbooks; validate schemas; reject unsafe/unsupported steps; expose provenance and tests. |
| Analyst CLI | GODMAN has an interactive text CLI and commands such as `/cyber`, `/checkup`, `/events`, and `/audit`. | A dedicated offline investigation CLI that accepts fixture/evidence input, validates it, correlates, triages, selects guidance and exports a reproducible report is not established by the current coverage matrix. |
| Evidence triage/reporting | Limited workspace log triage, candidate IOC extraction, static file inspection, selected Windows event collection and point-in-time checkup exist. | Unified evidence schema, source provenance, independent integrity/authenticity status, bounded case lifecycle, deterministic correlation, report export, retention controls and end-to-end tests. |

## Current limitations to preserve in product claims

- Windows collectors are point-in-time, bounded analyst aids; not continuous EDR.
- Caller assertions and heuristic scores are not authenticated evidence or proof of compromise.
- URL structure checks are offline and do not establish reputation or verdict.
- ZIP inspection is metadata-only; it does not extract or execute content.
- Firewall inventory/planning does not enforce or change firewall policy.
- Console approval is not cryptographic owner authentication.
- Secure remote access, protected self-update, continuous monitoring and automated containment remain unimplemented.

## Acceptance gates

1. **Knowledge/playbooks:** versioned schema; source and review date; applicability; confidence and limitations; safe deterministic steps; test fixtures; no untrusted text treated as agent instruction.
2. **Engine:** bounded inputs/results; deterministic ranking; schema validation; unsafe action rejection; provenance in every result; malformed/oversized corpus tests.
3. **Analyst CLI:** fixture-only mode; stable exit codes; strict input/output paths; redaction; JSON report; no network or host side effects by default; end-to-end positive and negative tests.
4. **Evidence workflow:** source identity, collection time, ingestion time, hash/integrity status and authentication status represented separately; explicit missing telemetry; deterministic replay; retention and export controls.
5. **Integration:** run compile and full unit suite on supported Python versions; validate exact PR head in CI; Windows integration on disposable VM; document failures and limitations before release.

## Next implementation order

1. Define shared versioned evidence and playbook schemas.
2. Implement offline reviewed-playbook retrieval and safety validation.
3. Build a dedicated fixture-based analyst CLI over existing triage/correlation primitives.
4. Add provenance-aware report export and deterministic replay.
5. Integrate the central authorization/audit core only after reconciling APIs against current main.
6. Add live telemetry and reversible response adapters as separately gated work.

Production readiness requires demonstrated tests, owner/device validation, secure authorization, rollback and independent review—not documentation alone.
