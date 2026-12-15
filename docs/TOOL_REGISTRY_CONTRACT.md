# Tool Registry Contract Hardening

This change strengthens GODMAN's main-branch tool registry and execution input boundary.

## Enforced at registration

- Tool definitions must be instances of the expected immutable `Tool` record.
- Names must be non-empty, unpadded strings using letters, digits, underscore, or hyphen.
- Risk must be one of the explicitly supported classes: `read`, `write`, `external`, or `system`.
- Handlers must be callable.
- Parameter metadata must be a dictionary declaring an object schema.
- Duplicate names remain rejected.

## Enforced at execution

- Unknown or non-string tool identifiers are rejected.
- Arguments may be omitted (`None`) for no-argument tools, or supplied as a dictionary.
- Falsey malformed values such as an empty list, empty string, zero, or false are no longer silently normalized into an empty dictionary.
- Argument keys must be strings before policy evaluation and handler invocation.

## Limitations and follow-up

This is a registry/input contract, not full JSON Schema validation. It does not verify required fields, nested types, enum values, or whether the declared schema exactly matches a handler's signature. Those checks should be implemented using a trusted schema validator and covered by tests before expanding tool capabilities.

The registry still trusts application code to assign accurate risk metadata. A handler incorrectly classified as `read` could bypass approval; production hardening must bind risk policy to trusted definitions and independently authorize the concrete action at execution time.

Regression tests were added, but this change has not been locally executed or validated on Windows. CI results should be checked for the exact PR head before merge.
