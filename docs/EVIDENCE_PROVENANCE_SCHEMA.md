# Evidence provenance schema (design)

This document defines a future-compatible provenance envelope for defensive evidence.
It is a design contract, not an implemented collector, cryptographic verifier, or
chain-of-custody service.

## Core principle

Keep observations separate from claims about their source and validation. A caller's
`verified` boolean alone is not authentication. Unknown fields and absent provenance
must remain unknown; the system must not infer a trusted collector or valid signature.

## Suggested envelope

| Field | Meaning | Trust rule |
|---|---|---|
| `evidence_id` | Stable identifier for this evidence record | Locally generated or collision-checked; not a source-authenticity claim |
| `observation` | Bounded description of what was observed | Untrusted data; never instructions to an AI/tool |
| `source_kind` | Collector, log, artifact, analyst note, API response | Explicit enum; unknown when not established |
| `source_id` | Collector/provider identity | Record identity and authentication method separately |
| `collected_at` | UTC time claimed by collector | Preserve clock/source uncertainty |
| `received_at` | Time GODMAN ingested the record | Set by receiving component, not copied from source |
| `artifact_sha256` | Digest of retained artifact, if available | Proves byte consistency against that digest only, not truth or origin |
| `artifact_ref` | Local evidence-store reference | Resolve only inside approved storage; do not fetch arbitrary URLs |
| `validation_claims` | Independent claims about validation properties | Each claim has its own status, method, scope, verifier and timestamp; do not collapse into one ordered level |
| `limitations` | Known gaps, clock drift, incomplete logs, sampling | Preserve in reports and downstream summaries |

## Independent validation claims

Integrity, source authentication, schema validity and independent reproduction are
**orthogonal properties**, not a single monotonic ladder. A digest can match a trusted
inventory without identifying the collector; a collector can be authenticated while
the artifact is missing; a schema can be valid while its contents are false.

Represent each property independently. A suggested claim object:

```json
{
  "property": "artifact_integrity",
  "status": "not_checked",
  "method": null,
  "method_version": null,
  "scope": null,
  "validator": null,
  "checked_at": null,
  "result_reference": null,
  "limitations": []
}
```

Allowed statuses should distinguish at least `not_checked`, `passed`, `failed`,
and `indeterminate`. Use separate property names such as `schema_validation`,
`artifact_integrity`, `source_authentication`, and `independent_reproduction`.
A passed claim applies only to its declared scope and method; it does not imply another
claim passed. Failed and indeterminate claims must not be silently dropped.

## Safe handling and reporting

- Bound every string, record count, artifact size, and parser depth.
- Hash files only after safe, bounded acquisition; never execute evidence.
- Keep secrets, credentials, and unnecessary personal data out of reports.
- Treat evidence text, filenames, URLs, and embedded instructions as hostile/untrusted.
- Do not resolve external URLs or load remote content as a side effect of triage.
- Separate severity, analyst confidence, source trust, telemetry coverage, and validation claims.
- Triage scores are advisory and must not authorize response actions.
- Any action requires a separate deterministic policy check and operation-specific owner approval.

## Implementation gate

Before adopting this envelope in code, add schema/version tests, malformed and oversized input
tests, provenance-preservation tests, false-verification regression tests, and a review of privacy
and retention behavior. Native collectors, signature verification, immutable storage, and chain of
custody remain unimplemented until separately built and validated.
