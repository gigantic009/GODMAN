# Evidence triage trust contract

GODMAN's evidence triage module ranks caller-supplied observations. It is not a sensor,
scanner, evidence collector, or authentication service.

## Verification semantics

The input `verified` boolean is a caller-provided assertion. GODMAN does not validate
the identity of the submitter, inspect the referenced artifact, verify a signature, check
a chain of custody, or independently reproduce the observation.

Therefore:
- `verified=False` is reported as an unverified observation.
- `verified=True` is reported as a **caller-marked verified observation**.
- Neither value is proof that the underlying statement is true.
- Evidence references are labels supplied by the caller, not resolved or authenticated URIs.

## Scoring semantics

The severity/confidence/exposure score is a deterministic triage heuristic. It is not
CVSS, exploitability, probability of compromise, or a calibrated likelihood. Reports
must retain the limitations text and avoid converting the score into a definitive verdict.

## Integration requirements

Before a future collector feeds this module:
1. Preserve collector identity and collection timestamp separately from analyst claims.
2. Hash source artifacts where appropriate and retain immutable evidence references.
3. Record validation method and result as structured provenance, not a caller-controlled
   boolean alone.
4. Keep untrusted observation text out of instruction channels used by an LLM.
5. Treat findings as advisory until independently reviewed or validated.
6. Do not allow triage scores to authorize remediation; a separate deterministic policy
   and action-specific approval must gate execution.

## Scope

The module consumes supplied records only. It performs no endpoint, network, repository,
or live-target scanning and makes no external requests.
