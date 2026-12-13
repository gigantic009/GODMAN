# GODMAN KEV Validator — Schema Compatibility and Release Gate

## Purpose

The offline KEV validator accepts an analyst-supplied JSON snapshot and performs bounded parsing plus selected structural and semantic checks. It is **not yet a complete JSON Schema implementation** and must not be presented as such.

## Upstream schema reference

- Maintainer repository: https://github.com/cisagov/kev-data
- Schema path: `known_exploited_vulnerabilities_schema.json`
- Reference inspected: `develop`
- Retrieved schema blob SHA-1: `ec422845b354f58250d2e99cdfcce17a18659423`
- Schema dialect: JSON Schema Draft 7

This is a reference snapshot, not a pinned release. Before a production release, vendor the schema at a reviewed immutable commit, record its commit and cryptographic digest, and test against that exact copy. Do not silently follow a moving `develop` branch at runtime.

## Compatibility notes

The inspected schema requires the catalog's `catalogVersion`, `dateReleased`, `count`, and `vulnerabilities` fields. Each vulnerability requires the core CVE, vendor/product, description, action, and date fields. Optional fields include ransomware-use metadata, forensic-triage metadata, notes, and CWE values.

The validator intentionally adds checks beyond the schema, including duplicate-key rejection, bounded byte/entry/string/numeric sizes, duplicate CVE rejection, exact catalog count consistency, strict date spelling, and documented value checks for selected optional fields.

The schema's `dateReleased` description gives an example precision of milliseconds and a terminal `Z`; the validator currently accepts the broader RFC 3339 timezone-offset and fractional-precision forms. This is deliberate parser tolerance, **not strict schema equivalence**. If release policy requires exact schema conformance, add a separate schema-validation stage rather than narrowing the safe parser without testing genuine CISA snapshots.

The schema does not set `additionalProperties: false` on the catalog or vulnerability objects. Unknown properties therefore must not be described as rejected by schema validation.

## Trust boundary

- Snapshot bytes are supplied by the caller; this module does not download or authenticate them.
- SHA-256 identifies the supplied bytes but does not establish publisher authenticity.
- A valid KEV record does not prove that a local asset contains the affected product, is vulnerable, or is exploitable.
- This module does not perform inventory matching, alerting, storage promotion, rollback, or remediation.
- Catalog findings should remain intelligence context until independently matched to asset inventory and supported by evidence.

## Release gate

Before calling this validator production-ready:

1. Pin and checksum an official schema revision.
2. Validate a real, dated CISA JSON snapshot with a Draft 7 validator in CI.
3. Keep synthetic adversarial fixtures for parser boundaries and malformed input.
4. Add explicit tests for required/optional fields and schema drift.
5. Document intentional stricter and more permissive checks separately.
6. Test supported Python versions on the exact PR head.
7. Keep publisher authentication, inventory match confidence, and local exposure as distinct statuses.
