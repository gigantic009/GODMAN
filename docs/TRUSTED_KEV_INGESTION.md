# Trusted Threat-Intelligence Ingestion — Design and Acceptance Gates

**Status: designed, not implemented.** This document defines the next safe research capability for GODMAN. It does not claim that a feed downloader, parser, signature verifier, scheduler, or alerting integration currently exists.

## Initial source: CISA Known Exploited Vulnerabilities (KEV)

Use the official CISA catalog as a prioritization signal, not as a complete vulnerability inventory or proof that a local asset is vulnerable.

- Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- JSON Schema: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json
- CISA resource page: https://www.cisa.gov/resources-tools/resources/kev-catalog
- Public mirror and schema history: https://github.com/cisagov/kev-data

The upstream schema and feed can change. Implementation must pin neither an undocumented schema copy nor an assumption about field order; schema version and retrieval time must be recorded with every imported snapshot.

## Safe ingestion pipeline

1. **Explicit network boundary:** a separately invoked research/update command fetches only configured allowlisted HTTPS source URLs. Ordinary posture, triage, and response commands remain offline. No feed content is executed.
2. **Bounded transport:** enforce connect/read timeouts, maximum response bytes, redirect limits, TLS verification, and content-type checks. Reject unexpected hosts after redirects. Never follow feed-provided URLs automatically.
3. **Atomic snapshot:** write to a temporary file, validate fully, then atomically promote. Preserve the last-known-good catalog if fetch, parsing, or validation fails.
4. **Strict parsing:** UTF-8 JSON only; reject duplicate keys, non-standard constants, excessive nesting, oversized strings/arrays, and unknown or malformed required fields. Avoid unbounded decompression.
5. **Schema and semantic validation:** validate against the official schema fetched from its pinned/recorded source; additionally validate unique CVE IDs, date formats, required metadata, and catalog version. Schema validation alone is not source authenticity.
6. **Provenance:** record source URL, retrieval UTC time, catalog version, byte count, SHA-256, validation result, and software/schema version. A hash proves snapshot identity, not publisher authenticity.
7. **Trust and freshness:** show feed age and last successful update. Mark stale/failed updates visibly; never silently treat stale intelligence as current. Do not claim cryptographic authenticity unless a supported signature mechanism is actually verified.
8. **Analyst correlation:** match KEV CVEs only against an explicit local inventory with source and confidence. Distinguish “catalog entry exists,” “possible product/version match,” and “confirmed affected asset.” Unknown versions must remain unknown.
9. **Safe output:** display concise advisory data and remediation references as inert text. Escape HTML/terminal control sequences, do not auto-open links, execute commands, install patches, or alter firewall rules.
10. **Owner-controlled lifecycle:** offline export, retention limits, delete/refresh controls, dry-run first, and no autonomous remediation based solely on intelligence-feed content.

## Required tests before implementation is release-eligible

### Parser and schema
- Valid official-shaped fixture imports deterministically.
- Missing required top-level fields and malformed catalog metadata fail closed.
- Duplicate JSON keys, NaN/Infinity, invalid UTF-8, excessive nesting, and oversized feed fail closed.
- Duplicate CVE identifiers and invalid date values are rejected.
- Unknown optional fields are handled according to schema policy; no unsafe coercion.

### Transport and update safety
- Timeout, TLS error, HTTP error, redirect to unapproved host, wrong content type, and truncated response preserve last-known-good snapshot.
- Failed validation never replaces the active catalog.
- Temporary files are cleaned up after failure; promotion is atomic.
- Offline commands perform zero network requests.

### Provenance and correlation
- Snapshot hash is reproducible for stored bytes; metadata identifies retrieval time and source.
- Stale feed produces an explicit warning.
- No inventory match is presented as confirmed vulnerability without product/version evidence.
- Feed strings containing terminal escapes or HTML markup render inertly.
- KEV data alone never triggers host scanning, patching, firewall changes, or containment.

## Implementation sequence

1. Add fixture-based strict parser and schema-validation module with no network access.
2. Add deterministic unit tests and a checked-in minimal, clearly dated synthetic fixture (do not redistribute a full catalog without reviewing its license/maintenance).
3. Add allowlisted fetch command with bounded transport and atomic last-known-good storage.
4. Add provenance/freshness report and offline CLI correlation against explicitly supplied inventory.
5. Add CI tests, dependency/security review, Windows disposable-VM validation, and documented failure recovery.
6. Keep production status “limited” until owner approval, rollback/recovery validation, and operational tests pass.

## Safety boundary

GODMAN is a defensive, owner-controlled assistant. Threat-intelligence records are untrusted data. They may inform analyst prioritization, but cannot expand authority, scope, network targets, or permitted actions. All consequential response actions require independent evidence, explicit owner approval, verification, and rollback.
