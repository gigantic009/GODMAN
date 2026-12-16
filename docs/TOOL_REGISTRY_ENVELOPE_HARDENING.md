# Tool Registry Envelope Hardening

This change strengthens the local tool boundary before authorization and dispatch.

## Enforced by this patch

- Tool identifiers must be lowercase identifiers, start with a letter, and be at most 64 characters.
- Registration rejects unknown risk labels, non-callable handlers, and parameter metadata that is not an object schema.
- Execution rejects malformed argument containers and non-string dictionary keys instead of coercing falsey values into an empty object.
- Runtime validation enforces the supported JSON Schema subset: object properties, required fields, additional-property rejection, primitive types, enums, numeric/string/array bounds, and recursively validated array items.
- Unsupported schema keywords are rejected at registration rather than silently ignored.
- The policy validates the risk label before the read-only fast path.
- An explicitly supplied invalid approval callback is not silently replaced by console approval.

## Limits and follow-up

This is intentionally not a full JSON Schema implementation: formats, pattern constraints, unions, references, conditional schemas, and handler-signature equivalence are not supported. Unsupported keywords are rejected. A schema that omits a necessary constraint can still be too permissive, and this validator does not prove a handler matches its declared schema. Risk labels remain application-supplied metadata; a dangerous handler incorrectly labeled read remains a design risk. Approval is still console-based, not cryptographic owner authentication. Audit persistence and side-effect reconciliation require separate reliability work.

Run the complete offline test suite and platform-specific tests before merging. Regression tests now cover missing/extra fields, nested types, enums, numeric and array bounds, and rejection before approval/dispatch. They have been committed but have not been executed in this engineering run.
