# Offline KEV parser — implementation status

**Implemented on branch `feat/offline-kev-catalog-parser-20261213`; not yet integrated or release-ready.**

This increment adds `src/jarvis/kev_catalog.py`, a network-free parser/validator for bounded CISA KEV JSON bytes, plus synthetic fixture tests in `tests/test_kev_catalog.py`.

## Checks implemented

- UTF-8 JSON decoding with duplicate-key rejection and non-standard constant rejection.
- 25 MiB input bound and 100,000-record bound.
- Required catalog envelope fields, integer count (bool rejected), count/list consistency.
- Required KEV entry fields and allowlisted known optional fields.
- CVE identifier format and uniqueness.
- ISO date checks, bounded non-empty text fields, known enum values, and CWE identifier checks.
- Stable error codes that do not include feed text.
- Pure offline function: no downloader, network call, file writes, or remediation.

## Important limitations

- This is core semantic validation, **not full validation against CISA's official JSON Schema**.
- The schema/feed are mutable upstream artifacts; a future release should record/pin schema identity and validate real catalog fixtures.
- The function returns parsed data but does not store snapshots, calculate provenance metadata, perform inventory correlation, or implement atomic last-known-good recovery.
- No claim of source authenticity: HTTPS/source identity and a content hash alone do not prove catalog authorship.
- No production readiness claim; tests and CI must pass on the exact commit and Windows integration/recovery tests remain required.

## Research source

CISA KEV catalog and schema/feed links are documented in [TRUSTED_KEV_INGESTION.md](TRUSTED_KEV_INGESTION.md). CISA's upstream mirror describes the JSON feed and schema and states that it is synchronized from the CISA catalog: https://github.com/cisagov/kev-data
