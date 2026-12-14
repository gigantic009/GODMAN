# One-time exact-action approval primitive

This module adds a small in-process approval-grant mechanism for future GODMAN
high-impact tool execution. It is **not yet wired into ToolRegistry.execute** and
does not itself authenticate the human owner.

## Properties

- Confirmation is presented with a detached canonical action envelope.
- The digest binds actor, tool, target, normalized JSON arguments, risk, and policy version.
- Grants expire after a configurable 1–300 second interval (default 60 seconds).
- Consumption is atomic under a lock and removes the token before checking the request.
  A mismatched attempt burns the token; reuse and concurrent double-consumption fail.
- Pending grants are capped (default 10,000; configurable up to 100,000); expired grants
  are reclaimed when new grants are requested. Capacity exhaustion denies new approvals.
- Token input is type-checked; malformed token types fail closed instead of raising an
  incidental dictionary-key error.
- Non-JSON values, non-finite numbers, representation-changing serialization, and
  envelopes above 64 KiB are rejected.
- No action executes in this module. Integrators must consume immediately before
  the operation and avoid any mutable gap between check and use.

## Trust and deployment limitations

The confirmation callback must be supplied by a trusted UI/authentication layer.
A callback that always returns true is not owner authentication. Grants and their
random tokens exist only in process memory and are lost on restart; this module
does not secure the process, policy file, host account, or token against a local
administrator or compromised Python runtime. It does not implement Windows SID
binding, protected bootstrap, signed policy, durable audit receipts, or rollback.
Production use requires integration review, Windows disposable-VM tests, and a
recovery/kill-switch exercise.

## Research basis

OWASP AI Agent Security Cheat Sheet, Tool Authorization Middleware and High-Impact
Action Integrity Controls:
https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html

OWASP guidance recommends binding approval to the exact actor, tool, target,
normalized parameters, timestamp/expiry and consuming authorization atomically
immediately before execution. This module is a narrow prototype of those mechanics,
not a claim of complete OWASP compliance.
