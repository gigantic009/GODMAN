# Authorization Envelope Validation Before Read Fast Paths

SecurityPolicy.authorize is a local execution boundary. It validates the request envelope before granting any risk-class shortcut. Malformed arguments or unknown risk values must not bypass checks because a caller labels an action read-only.

## Enforced invariants
- Tool identifiers are non-empty strings without surrounding whitespace.
- Arguments are dictionaries with string keys.
- Risk is one of read, write, external, or system.
- The approval callback is callable at policy construction.
- Only a valid read request takes the no-prompt fast path.
- Other recognized risk classes invoke the approval callback after validation.

## Scope and limitations
This validates the Python request envelope; it does not validate each tool JSON Schema, authenticate the owner, sandbox handlers, or prove a registered handler safe. The default console prompt is interaction, not strong identity authentication. Pair policy checks with least-privilege OS permissions, exact-action approval for high-impact operations, audit logging, and adversarial tests.

## Validation
Focused tests use standard-library unittest. No local or GitHub CI pass is claimed until workflows run on this branch.
