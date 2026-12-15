# Tool Registry Envelope Hardening

This change strengthens the local tool boundary before authorization and dispatch.

## Enforced by this patch

- Tool identifiers must be lowercase identifiers, start with a letter, and be at most 64 characters.
- Registration rejects unknown risk labels, non-callable handlers, and parameter metadata that is not an object schema.
- Execution rejects malformed argument containers and non-string dictionary keys instead of coercing falsey values into an empty object.
- The policy validates the risk label before the read-only fast path.
- An explicitly supplied invalid approval callback is not silently replaced by console approval.

## Limits and follow-up

This is not a full JSON Schema validator and does not prove a handler matches its declared schema. Risk labels remain application-supplied metadata; a dangerous handler incorrectly labeled read remains a design risk. Approval is still console-based, not cryptographic owner authentication. Audit persistence and side-effect reconciliation require separate reliability work.

Run the complete offline test suite and platform-specific tests before merging. Tests in this branch have been authored but not executed in this engineering run.
