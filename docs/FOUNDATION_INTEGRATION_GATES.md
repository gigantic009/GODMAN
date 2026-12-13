# Foundational Defensive Capabilities — Integration Gates

**Status: acceptance plan; implementation and device validation are not complete.**

This document turns the first four endpoint-defence foundations into integration gates. It is intentionally stricter than a feature checklist: individual modules do not count as integrated until their shared authority, evidence, failure, and recovery contracts are exercised together.

## Required foundation seams

The four foundations in the initial endpoint build order are:

1. **Owner trust and authority:** identity-bound authorization, protected configuration, least privilege, explicit scope, and independent recovery.
2. **Firewall policy lifecycle:** read current policy, produce a reviewable diff, backup, dry-run, owner approval, apply, read-back verify, and rollback.
3. **Endpoint telemetry:** bounded local event collection, Defender/security event normalization, integrity signals, sensor-health state, privacy/retention controls, and deterministic alert evidence.
4. **Safe malware/phishing triage:** safe metadata and content inspection, bounded Defender scanning, offline structural URL checks, and any reputation integration isolated behind an explicit network/update boundary.

Current implementation status must continue to be reported in `docs/REQUESTED_FEATURE_COVERAGE.md`. This plan does not upgrade any row to implemented.

## Shared integration contract

Every foundation adapter must emit a common result envelope:

- stable capability and operation identifier;
- UTC observation time and local source identity;
- scope and authorization decision;
- status: success, partial, denied, unavailable, stale, or failed;
- bounded findings with evidence references and confidence;
- sanitized diagnostic code (not raw exception text or sensitive command output);
- elapsed time and resource/record bounds;
- whether a side effect was attempted, verified, or rolled back.

No adapter may claim success from an exit code alone when a state-changing operation requires read-back verification. Partial collection must be explicit and must not be converted into a clean bill of health.

## Integration acceptance gates

### Gate A — Authority and scope

- An untrusted caller cannot invoke privileged actions or change policy.
- Owner identity is resolved from the current Windows security context; no plaintext reusable password is stored.
- Approval is bound to a human-readable action, target, diff, expiry, and operation ID; stale approval cannot authorize a different action.
- Default target is the local endpoint. Other hosts, broad network targets, and remote control are denied by default.
- Policy/configuration integrity failure disables consequential actions and exposes a recoverable, auditable failure.
- A documented independent recovery path and kill switch are exercised on a disposable VM.

### Gate B — Firewall transaction

- Capture effective profile/rule state before proposing changes.
- Generate a deterministic diff and preserve an access-safe backup.
- Dry-run changes no state; tests assert this using adapter mocks.
- Apply only a validated, narrow, owner-approved plan.
- Read back effective state and compare it with the intended state.
- Any partial apply, unexpected state, or verification failure triggers rollback.
- Rollback is itself verified; failed rollback raises a high-priority incident and disables further automatic changes.
- Self-lockout guard protects management access and preserves a known recovery path.
- Tests cover duplicate rules, malformed plans, concurrent state drift, denied approval, timeout, partial apply, verification mismatch, and rollback failure.

### Gate C — Telemetry and sensor health

- Collect only documented local sources with explicit record/time bounds.
- Normalize events while preserving original event IDs, source, and timestamps.
- Deduplicate deterministically; correlation never merges different hosts or invents missing identity.
- Track last successful poll, source availability, dropped/invalid records, and permission errors.
- A stopped, stale, or permission-blocked sensor is reported as **unknown coverage**, not “no threats.”
- Retention, export, and deletion are owner-visible; secrets and unnecessary personal data are excluded.
- Tests cover empty logs, malformed events, clock skew, duplicate events, unavailable sources, stale sensors, and bounded high-volume inputs.

### Gate D — Triage and analyst workflow

- File/URL inputs are treated as untrusted data; analysis never executes content or follows embedded links.
- Network reputation is an explicitly invoked adapter with allowlisted destinations, timeouts, size limits, and no ambient network access in offline commands.
- Findings preserve source, method, confidence, timestamp, and evidence hash where applicable.
- A triage finding can recommend investigation but cannot independently authorize firewall edits, patching, deletion, or containment.
- Analyst case records connect capability outputs through immutable event/evidence references, with redaction and retention controls.
- Tests cover malicious filenames, terminal control characters, oversized files/archives, URL parser edge cases, unavailable reputation services, and conflicting evidence.

## End-to-end release scenarios

Run on a disposable Windows VM and record the exact OS/build, GODMAN revision, privileges, test data, and result:

1. **Healthy endpoint:** all four capabilities return bounded evidence; dashboard states exactly what was and was not checked.
2. **Insufficient privileges:** read-only data is reported where possible; protected operations are denied without prompting for secrets or degrading into unsafe fallback.
3. **Sensor unavailable:** checkup reports partial/unknown coverage and a clear recovery hint; no “all clear.”
4. **Firewall drift:** a proposed change is previewed, denied approval leaves state unchanged, approved change is verified, and forced verification failure rolls back.
5. **Malicious evidence/feed fixture:** strict validation rejects hostile or malformed content; no command execution, network pivot, or authority expansion occurs.
6. **Interrupted operation:** process termination or adapter failure leaves a recoverable state and a durable sanitized audit record.
7. **Evidence export/delete:** owner can export a case with provenance and remove retained data according to documented policy.

## CI and release policy

- Unit tests use fake adapters and never alter host firewall, Defender settings, event logs, or network state.
- Static checks, type/compile checks, test suite, dependency/security baseline, and secret scan are required CI gates.
- Windows integration tests run only in a disposable VM or explicitly provisioned runner with a recovery snapshot.
- Every release records test results against the exact commit; older CI results do not validate a newer head.
- Production status requires all four gates, end-to-end scenarios, rollback demonstration, owner review, and documented limitations to pass.
- Until then, label capabilities **experimental/limited**, state what is not covered, and keep consequential actions disabled by default.

## References

- GODMAN status matrix: [REQUESTED_FEATURE_COVERAGE.md](REQUESTED_FEATURE_COVERAGE.md)
- CISA KEV ingestion safety plan: [TRUSTED_KEV_INGESTION.md](TRUSTED_KEV_INGESTION.md)
- NIST Cybersecurity Framework 2.0: https://www.nist.gov/cyberframework
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- Microsoft Windows Firewall with Advanced Security: https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/

