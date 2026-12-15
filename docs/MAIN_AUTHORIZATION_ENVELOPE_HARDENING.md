# Main-branch authorization envelope hardening

This candidate closes several input-validation gaps in the current execution boundary.

## Controls added

- Validate tool identifiers and explicit risk classes before authorization shortcuts.
- Validate argument containers and string keys before the read-only fast path.
- Only `None` selects the interactive approval callback; invalid supplied callbacks fail closed.
- Reject tool registrations with invalid names, unknown risk classes, non-callable handlers, or non-object parameter schemas.
- Reject falsey malformed execution arguments rather than silently converting them to an empty object.

## Regression coverage

`tests/test_main_authorization_boundary.py` covers unknown risk bypass, malformed read arguments, invalid falsey callbacks, registry risk/handler validation, malformed execution inputs, and valid read-tool compatibility.

## Limitations and follow-up

This is not complete JSON Schema validation: handler-specific argument validation still depends on each tool and its schema. The registry remains trusted application configuration; a maliciously registered read-risk handler can still perform side effects. The audit persistence semantics after a handler has executed also need a separate design so a logging exception is not mistaken for action failure and retried blindly.

Run the full test suite and exact-head CI before integration. This branch has not been locally executed or Windows-tested.
