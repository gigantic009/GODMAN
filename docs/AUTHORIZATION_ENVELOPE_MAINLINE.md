# Authorization Envelope Validation

GODMAN validates a tool request before any risk-policy fast path, including read-only requests.

## Boundary guarantees

- Tool names must be non-empty, unpadded strings within a fixed length.
- Risk labels are explicitly allowlisted.
- Arguments must be a dictionary containing only JSON-compatible values.
- Object keys must already be strings; implicit JSON key coercion is rejected.
- Non-finite floats, excessive nesting, excessive node counts, and payloads above 64 KiB are rejected.
- Approval callbacks receive a detached JSON round-trip snapshot, not the caller's mutable nested objects.
- Read requests bypass interactive approval only after the same envelope validation.

## Security limitations

This is input validation and callback snapshot isolation, not a complete execution authorization system. It does not authenticate the owner, bind approval to the eventual executor or target resource, prevent mutation in downstream code after authorization, implement one-time/expiring approval tokens, or protect the policy store. Tool-specific schemas and execution-time enforcement are still required. Console typing is not strong identity verification.

## Validation

The focused regression test file covers malformed envelopes, type/key rejection, non-finite values, bounded depth and size, detached nested snapshots, and denial behavior. Run it with the repository's normal test environment and ensure the src directory is on Python's import path. No test result should be considered successful until CI or a local test run reports it.
