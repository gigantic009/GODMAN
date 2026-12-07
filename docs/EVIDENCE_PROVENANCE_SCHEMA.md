# Evidence provenance schema (design)

This document defines a future-compatible provenance envelope for defensive evidence.
It is a design contract, not an implemented collector, cryptographic verifier, or
chain-of-custody service.

## Core principle

Keep the observation separate from claims about its source and validation. A caller's
`verified` boolean alone is not authentication. Unknown fields and absent provenance
must remain unknown; the system must not infer a trusted collector or a valid signature.

## Suggested envelope

| Field | Meaning | Trust rule |
|---|---|---|
| `evidence_id` | Stable identifier for this evidence record | Locally generated or collision-checked; not a source authenticity claim |
| `observation` | Bounded description of what was observed | Untrusted data; never instructions to an AI/tool |
| `source_kind` | Collector, log, artifact, analyst note, API response | Explicit enum; unknown when not established |
| `source_id` | Collector/provider identity | Record identity and authentication method separately |
| `collected_at` | UTC time claimed by collector | Preserve clock/source uncertainty |
| `received_at` | Time GODMAN ingested the record | Set by the receiving component, not copied from source |
| `artifact_sha256` | Digest of retained artifact, if available | Proves byte consistency against that digest only, not truth or origin |
| `artifact_ref` | Local evidence-store reference | Resolve only inside approved storage; do not fetch arbitrary URLs |
| `validation_method` | Schema, signature, reproduction, manual review, etc. | Version and result must be explicit |
| `validation_status` | `not_checked`, `schema_valid`, `integrity_checked`, `source_authenticated`, `independently_reproduced` | These are distinct states; never promote automatically between them |
| `validator` | Tool/version or reviewer responsible | Required for any validation status beyond not checked |
| `limitations` | Known gaps, clock drift, incomplete logs, sampling | Preserve in reports and downstream summaries |

## Verification levels

1. **Unattributed** — no reliable source identity or validation available.
2. **Schema-valid** — record conforms to a versioned schema; content truth is not established.
3. **Integrity-checked** — a digest or signature check succeeded against a known key/context; origin and correctness depend on that context.
4. **Source-authenticated** — source identity was authenticated using a documented mechanism; the observation may still be inaccurate.
5. **Independently reproduced** — a separate procedure reproduced the specific observation; scope and reproduction conditions must be recorded.

A higher label requires explicit evidence and a named, versioned validation procedure. A caller-supplied label is metadata only and must not be accepted as a validation result.

## Safe handling and reporting

- Bound every string, record count, artifact size, and parser depth.
- Hash files only after safe, bounded acquisition; never execute evidence.
- Keep secrets, credentials, and unnecessary personal data out of reports.
- Treat evidence text, filenames, URLs, and embedded instructions as hostile/untrusted.
- Do not resolve external URLs or load remote content as a side effect of triage.
- Separate severity, analyst confidence, source trust, telemetry coverage, and validation status.
- Triage scores are advisory and must not authorize response actions.
- Any action requires a separate deterministic policy check and operation-specific owner approval.

## Implementation gate

Before adopting this envelope in code, add schema/version tests, malformed and oversized input
tests, provenance-preservation tests, false-verification regression tests, and a review of privacy
and retention behavior. Native collectors, signature verification, immutable storage, and chain of
custody remain unimplemented until separately built and validated.
