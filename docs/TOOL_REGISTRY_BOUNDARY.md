# Tool Registry Registration Boundary

This change hardens the boundary where Python code registers a callable as a GODMAN tool and exposes its parameter schema to the model.

## Guarantees added

- Registration accepts only the concrete `Tool` definition type.
- Names must be non-empty, unpadded strings no longer than 128 characters.
- Descriptions must be non-empty and bounded to 4096 characters.
- Risk labels are checked against the explicit `read`, `write`, `external`, and `system` allowlist at registration time.
- Handlers must be callable.
- Parameter schemas must be object schemas with a properties dictionary, a required list that references declared properties, and `additionalProperties: false`.
- Schema values must serialize as finite JSON and the encoded schema is limited to 64 KiB.
- Registry stores a deep-copied schema and returns deep copies to model-facing consumers, preventing external mutation of its internal schema.
- Only `None` represents omitted execution arguments. Falsy malformed values such as an empty list are no longer silently replaced with an empty dictionary.

## Tests

`tests/test_tool_registry_boundary.py` covers invalid risk, names, handlers, schema structure, duplicate registration, caller mutation, returned-schema mutation, and malformed falsy arguments with audit outcome.

## Limitations / threat model

This is registration hygiene and schema-metadata isolation, not a sandbox or a complete authorization system.

- A malicious or compromised Python caller can still invoke handlers directly or modify process memory.
- Risk labels are trusted from the in-process tool author; this does not independently classify handler behavior.
- This validates schema structure, but does not implement complete JSON Schema validation of every incoming argument against every tool schema.
- It does not authenticate the owner, sign tool definitions, bind approvals to execution, prevent replay, or protect the process from local administrator compromise.
- Handler side effects still require least privilege, explicit policy, auditing, and platform-specific tests.

Run the repository's full test suite and CI against the exact PR head before accepting this change. No local execution or passing CI is claimed by this commit.
