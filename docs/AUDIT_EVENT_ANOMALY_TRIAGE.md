# Audit Event Anomaly Triage

`jarvis.audit_monitor.analyze_audit_events` is a deterministic, bounded triage helper for GODMAN's existing SQLite audit records after a caller retrieves them.

## Signals

- Repeated denied tool actions, grouped by tool.
- Repeated execution errors, grouped by tool.
- Elevated aggregate activity involving write, external, or system risk classes.
- Invalid or malformed records counted and excluded.

The caller controls a 1-second to 24-hour window and thresholds. The helper emits aggregate counts and alert categories only; it deliberately does not copy audit details or arguments into alert output.

## Safety and limitations

- Heuristic signal, not an intrusion or malware verdict.
- No automatic blocking, remediation, external reporting, or tool execution.
- Does not authenticate audit-record origins or detect an attacker who can rewrite the database.
- Input is expected to be a bounded batch from a trusted local retrieval layer; callers should impose a record-count cap.
- Clock correctness and database integrity remain external assumptions.
- Integrate with analyst workflows only after reviewing alert volume and false positives.

## Validation

Seven standard-library unittest cases are included. They cover repeated denials, time-window filtering, malformed rows, high-risk bursts, detail omission, invalid configuration, and unknown outcomes. Tests must be run in GODMAN's configured Python environment and CI before merge.
