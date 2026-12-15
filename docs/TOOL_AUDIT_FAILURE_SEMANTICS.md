# Tool Execution and Audit Persistence Failure

## Problem

A tool handler may complete a side effect and then the SQLite success-audit write can fail. Previously, the resulting exception looked like a generic tool failure even though the operation might already have happened. A caller that retries blindly could duplicate a non-idempotent action.

## Proposed behavior

The registry now separates authorization, handler execution, and success-audit persistence. If the handler returns but the success record cannot be written, it raises `AuditPersistenceError` with:

- `execution_completed = True`
- the tool name
- the handler result for reconciliation
- a message explicitly warning against blind retry

The result is not considered fully audited success. Operators must reconcile the action using the tool's own state or evidence before deciding whether to retry.

Handler exceptions remain the primary exception if error-audit persistence also fails. Approval denial likewise remains the primary exception if denial logging fails.

## Limitations / follow-up

This is not durable transaction coordination. It cannot atomically commit arbitrary external side effects and SQLite audit rows. It does not guarantee the audit database is healthy, nor prevent a process crash between handler completion and log write. Consequential tools should add action IDs, idempotency where supported, pre-execution durable intent records, and explicit reconciliation workflows. Audit-store availability should be monitored separately; high-risk execution policy should decide whether pre-action audit failure blocks execution.

## Validation

A regression test uses a handler with an observable side effect and an audit adapter that always raises. It asserts the handler ran once and the surfaced exception records completed execution and the result. Tests are authored; execution status must be established by CI.
