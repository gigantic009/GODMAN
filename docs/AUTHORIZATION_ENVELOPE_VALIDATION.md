# Authorization request envelope validation

The local SecurityPolicy validates the tool name, argument container, and risk
classification before applying its read-only fast path. This prevents malformed
Python runtime values from bypassing structural policy checks merely because a
caller labels a request as `read`.

The validation is deliberately narrow:
- tool name must be a non-empty string;
- arguments must be a dictionary;
- risk must be one of `read`, `write`, `external`, or `system`.

This does **not** authenticate the owner, validate tool-specific JSON schemas,
bind approval to an immutable action digest, prevent replay, or protect policy
storage against local tampering. Read permission is not proof of owner identity.
The existing typed console confirmation remains a basic approval mechanism,
not strong authentication.

Run the focused regression tests with:

```powershell
python -m unittest discover -s tests -p "test_security_policy_envelope.py" -v
```
