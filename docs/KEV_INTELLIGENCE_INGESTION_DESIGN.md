# GODMAN Defensive Vulnerability Intelligence: KEV Ingestion Design

**Status: design and acceptance criteria only. No feed importer, updater, inventory matcher, or vulnerability alerting is implemented by this document.**

## Goal

Add a reproducible, offline-first intelligence input that helps an analyst prioritize software inventory using CISA's Known Exploited Vulnerabilities (KEV) catalog. KEV membership is a prioritization signal for known exploitation, not proof that a particular local installation is vulnerable or exploitable.

Primary source:
- CISA catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Published JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- Schema and maintained data mirror: https://github.com/cisagov/kev-data

## Proposed architecture

1. **Fetch is a separate opt-in operation.** Analysis commands must not silently access the network. Downloader supports HTTPS only, bounded response size, finite timeout, redirect policy, and an explicit source allowlist.
2. **Treat the downloaded bytes as untrusted.** Parse with duplicate-key rejection, strict UTF-8, nesting/string/document bounds, and schema validation against a pinned or reviewed CISA schema.
3. **Validate catalog consistency.** Require expected top-level fields, a valid catalog release date/version, count equals the vulnerabilities array length, unique CVE identifiers, valid dates, and required entry fields. Reject malformed snapshots atomically; never partially publish.
4. **Preserve provenance.** Store the raw snapshot or content-addressed copy, SHA-256 digest, source URL, retrieval time, catalog version/date, schema revision/digest, and validation outcome. A digest proves byte identity only; it does not authenticate the publisher. TLS/source policy and optional detached-signature verification must be separately documented.
5. **Use immutable snapshots.** Validate in a temporary location, then atomically promote. Retain previous known-good data and support rollback. Never overwrite a valid catalog with a failed or truncated download.
6. **Inventory matching is advisory.** Accept an analyst-provided inventory; do not discover or scan other devices. Exact CPE/vendor/product/version matching is preferred. Fuzzy matches must be marked uncertain and require review. Missing version or product identity yields unknown, not safe.
7. **Separate risk signals.** Show KEV listed status, catalog due date, vendor remediation, local inventory match confidence, data freshness, and local exposure as distinct fields. Do not invent a GODMAN severity or equate KEV with CVSS.
8. **Human-controlled action.** Report and export findings; do not install patches, alter firewall rules, or remediate automatically in the first release.

## Acceptance tests

- Known-good fixture validates and is imported deterministically.
- Duplicate JSON keys, unknown schema-breaking fields, invalid dates, count mismatch, duplicate CVEs, invalid UTF-8, oversized payload, and deep nesting are rejected.
- A failed refresh leaves the previous known-good snapshot intact.
- Snapshot digest and provenance metadata are reproducible.
- Offline analysis performs no network calls.
- Exact known inventory matches are distinguished from ambiguous and unknown matches.
- Catalog-listed does not produce a claim of local exploitability without product/version evidence.
- Stale snapshots produce a visible freshness warning.
- No remediation or target discovery occurs.

## Release gates

Before implementation is called production-ready: fixture and fuzz tests pass; dependency and schema provenance are reviewed; downloader is tested with timeout, redirect, truncation, and hostile-server cases; atomic promotion and rollback are demonstrated; Windows integration is tested in a disposable VM; documentation states retention/privacy behavior; and the owner approves the release.

## Suggested incremental delivery

- **M1:** Offline schema-validated snapshot importer and fixture tests.
- **M2:** Opt-in bounded updater with provenance and atomic rollback.
- **M3:** Inventory file parser and exact-match report.
- **M4:** Analyst review workflow, stale-feed alert, export, and CI fuzz/regression coverage.