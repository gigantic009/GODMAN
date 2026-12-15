# Tamper-evident audit chain (prototype)

GODMAN's current SQLite audit log records tool name, risk, outcome, timestamp,
and bounded details. This module adds a small canonical hash-chain primitive
that can be used to validate an ordered event export or a future audit adapter.

Each event contains a sequence number, predecessor digest, JSON payload, and
SHA-256 digest over canonical JSON. Rewriting an event, changing its order, or
removing an event from the middle causes verification to fail.

## API

- `append_event(events, payload)`: validates JSON compatibility, copies the
  payload, and appends one chained event.
- `verify_chain(events)`: returns validity, number checked, and first failure
  reason; successful verification includes the head digest.

## Security limitations

This is an integrity-checking primitive, **not** a secure audit service:
- The chain is only as trustworthy as its storage and initial anchor.
- An attacker who can rewrite the whole chain can recompute every digest.
- It does not sign events, authenticate a collector, provide trusted time,
  encrypt data, or prevent deletion of the complete log.
- It currently operates on caller-provided in-memory events; it is not wired
  into GODMAN's SQLite AuditLog or live tool execution.
- Do not store secrets, credentials, raw sensitive command lines, or personal
  data in payloads. Redaction must happen before events reach this module.

For stronger evidence, future integration must persist atomically, periodically
anchor the head digest outside the writable host (or sign it with a protected
key), define retention, and test crash recovery and export provenance.
