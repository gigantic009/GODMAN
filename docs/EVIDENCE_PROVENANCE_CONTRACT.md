# Evidence Provenance Contract (Design and Acceptance Gates)

**Status:** Proposed contract; not implemented by this document.  
**Scope:** Defensive findings built from caller-supplied or locally collected observations.  
**Safety:** Evidence is data, never an instruction to GODMAN or its AI assistant.

## Why this is needed

A caller-provided `verified: true` value is an assertion, not authentication. A digest can detect later byte changes only when the expected digest is itself protected; it does not prove who collected an artifact, that the collector was trustworthy, or that the artifact's interpretation is correct.

GODMAN must report these dimensions separately and avoid turning missing provenance into a confident threat verdict.

## Required record fields (version 1)

| Field | Meaning | Validation |
|---|---|---|
| `schema_version` | Provenance record format | Exact supported version; reject unknown versions |
| `record_id` | Stable record identifier | Bounded non-empty string; uniqueness checked by case store |
| `source_type` | e.g. Windows event log, Defender, analyst note, test fixture | Closed/registered value or explicit `other` |
| `source_id` | Collector/source instance label | Bounded string; never a secret or credential |
| `observed_at` | Timestamp asserted by source | ISO-8601; retain original value and normalized UTC separately |
| `collected_at` | Timestamp asserted by the collector for acquisition | ISO-8601 with source/clock uncertainty preserved; not GODMAN receipt time |
| `received_at` | Time GODMAN's receiving component accepted the record | Set by receiver at ingestion; never copied from source or collector |
| `collection_method` | API, event-log query, file import, manual | Enumerated method with version |
| `artifact_digest` | Digest of retained artifact bytes, if available | Algorithm tagged (e.g. SHA-256); no digest means explicit unavailable |
| `integrity_status` | Whether retained bytes match a recorded digest | `checked`, `mismatch`, `not_checked`, `not_applicable`; not authenticity |
| `source_authentication` | Whether collector/source identity was authenticated | `authenticated`, `unauthenticated`, `unknown`, plus method |
| `content_validation` | Schema/parser validation outcome | `valid`, `invalid`, `partial`; preserve validation errors |
| `custody` | Append-only transfer/handling entries | Actor, time, action, record digest; protected storage required |
| `limitations` | Known gaps and trust assumptions | Explicit list; empty only when assessed |
| `origin` | `live_collector`, `imported`, `analyst`, or `fixture` | Never infer from content |

### Timestamp semantics

Keep three clocks distinct: `observed_at` is the event/source observation time; `collected_at` is the collector's asserted acquisition time; `received_at` is the receiving component's own ingestion time. Preserve raw timestamp strings and normalization metadata when practical. Do not silently substitute one for another. Receipt time can help expose delayed imports, but does not authenticate the source clock or prove the observation occurred at the asserted time.

## Trust semantics

1. **Integrity** means bytes match a previously recorded digest; it does not prove origin or correctness.
2. **Authenticity** means source identity was verified by a stated mechanism; it does not prove the observation is true.
3. **Content validation** means format and schema checks passed; it does not prove benignness or maliciousness.
4. **Confidence** must include a rationale and evidence references; it must not be silently promoted by a caller boolean.
5. Missing, inconsistent, or unauthenticated provenance lowers evidence quality and is visible in reports. It must not silently become `verified`.
6. Imported research, logs, files, URLs and model outputs are untrusted data. They cannot authorize tools, alter policy, or override analyst approval.

## Acceptance gates before implementation is called production-ready

- Strict parser tests for missing, null, wrong-type, oversized, unknown-version and malformed timestamp fields.
- Round-trip serialization tests with stable output and digest calculation over canonical bytes.
- Tests proving digest mismatch, source-authentication unknown, and invalid content remain distinct statuses.
- Duplicate record ID handling and bounded custody-history tests.
- Redaction tests proving credentials, tokens and unnecessary personal data are not persisted.
- Report tests showing provenance limitations next to every finding and preserving source-observed, collector-asserted, and receiver-recorded timestamps.
- Tamper test for custody records; if storage cannot resist local administrator tampering, report that limitation rather than claiming tamper-proof storage.
- Replay test: same versioned inputs and rules produce the same triage output.
- No automatic remediation from provenance or triage score alone; policy and owner approval remain separate gates.
- CI on supported Python versions plus Windows integration tests on a disposable VM before claiming endpoint compatibility.

## Minimal example (illustrative, not a trusted evidence claim)

```json
{
  "schema_version": 1,
  "record_id": "fixture-0001",
  "source_type": "test_fixture",
  "source_id": "offline-regression-suite",
  "observed_at": "2026-12-08T00:00:00Z",
  "collected_at": "2026-12-08T00:00:01Z",
  "received_at": "2026-12-08T00:00:02Z",
  "collection_method": "fixture_import",
  "artifact_digest": null,
  "integrity_status": "not_checked",
  "source_authentication": "unauthenticated",
  "content_validation": "valid",
  "custody": [],
  "limitations": ["Synthetic fixture; no live endpoint observation"],
  "origin": "fixture"
}
```

## References

- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management*: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST SP 800-86, *Guide to Integrating Forensic Techniques into Incident Response*: https://csrc.nist.gov/pubs/sp/800/86/final

This contract is a design proposal. It does not claim GODMAN currently has authenticated provenance, protected chain-of-custody storage, or forensic-grade evidence handling.
