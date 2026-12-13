# GODMAN Windows Endpoint Telemetry — Safe Monitoring Design

## Status

Design proposal only. No Sysmon installer, event subscription, background sensor, alert engine, or telemetry forwarding is implemented by this document. Treat every future component as experimental until it passes the release gates below.

## Evidence source and baseline

Prefer supported Windows Event Log APIs and existing Microsoft Defender telemetry before introducing a new kernel driver or packet capture component. Optional Sysmon integration can enrich process, network, file, registry, and configuration-change evidence without GODMAN taking over endpoint protection.

Official references:

- Microsoft Sysmon: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Microsoft Sysmon event interpretation: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events
- MITRE ATT&CK: https://attack.mitre.org/

Sysmon is an optional prerequisite, not silently installed or configured by GODMAN. Event availability depends on Sysmon version, configuration, host policy, and retention. Absence of an event is not proof that an activity did not occur.

## Initial bounded collection profile

Start with read-only, user-approved collection from the local `Microsoft-Windows-Sysmon/Operational` channel when present:

| Event | Analyst value | Initial policy |
|---|---|---|
| 1 — ProcessCreate | Image, command line, parent context, hashes, ProcessGUID | Include; redact secrets in command lines before display/export |
| 3 — NetworkConnect | Process-attributed network activity | Opt-in; disabled in Sysmon by default and can be high volume |
| 11 — FileCreate | File creation and overwrite, useful in startup/download paths | Include with bounded query and configurable path filters |
| 12–14 — RegistryEvent | Registry object/value changes, including persistence-relevant locations | Include with explicit location filters |
| 16 — Configuration change | Sensor configuration changed | High-priority sensor-health signal |
| 22 — DNS query | Process-associated DNS activity | Opt-in; review privacy and event volume |
| 4 — Service state change | Sysmon service state changed | Sensor-health signal; do not equate every state change with attack |

Do not enable high-volume Event ID 7 (ImageLoad) or 10 (ProcessAccess) by default. Microsoft documents that these can generate substantial telemetry; require a reviewed filter, measured volume, and explicit owner opt-in before collection.

## Trust, privacy, and correctness invariants

1. Collection is local, read-only, bounded by time range, record count, and output size; no remote host queries or network scanning.
2. Never change Sysmon configuration, Windows audit policy, Defender settings, or event-log retention automatically.
3. Preserve source channel, event ID, provider, record ID, UTC event time, collector time, host-local scope, and raw-event hash where practical. Hashes identify content; they do not authenticate the host or publisher.
4. Distinguish `observed`, `inferred`, `missing telemetry`, and `sensor unhealthy`. Never infer clean status from absent records or disabled sensors.
5. Treat command lines, paths, usernames, DNS names, and event payloads as potentially sensitive. Redact known credential/token patterns for presentation; minimize collection and define local retention/export controls.
6. A single event is context, not an automatic compromise verdict. Correlate process identity (ProcessGUID when available), time, parent-child relations, file hashes, and network evidence; surface uncertainty and benign alternatives.
7. Detection rules are versioned content, reviewed and tested separately from privileged response logic. No event should trigger firewall changes, process termination, deletion, or quarantine without an explicit approval policy and reversible action plan.
8. Sensor failure, log truncation, access denial, query timeout, and unsupported channel must be visible as coverage gaps, not silently swallowed.

## Analyst workflow

- `sensor status`: installed/provider status, channel availability, last observed event time, query permissions, and known coverage gaps.
- `collect`: bounded read-only query for a selected interval and event profile; export a case bundle only after preview and approval.
- `triage`: group events into process timelines; show raw event references, source timestamps, correlation confidence, and alternative explanations.
- `rule test`: replay a fixture against a versioned detection rule and report expected/actual matches; no live remediation.
- `case export`: include manifest, tool/version/config metadata, UTC time range, source record IDs, hashes, redaction summary, and explicit missing-data statement.

## Test and release gates

- Unit tests for event parsing, malformed XML/JSON payloads, UTC conversion, record limits, redaction, and schema/version drift.
- Fixtures for benign administration, software updates, suspicious persistence-like changes, process/network correlation, and empty or truncated logs.
- Windows integration tests on a disposable VM with and without Sysmon, with denied permissions, log rollover, service stopped, and unsupported versions.
- Demonstrate bounded memory/runtime, cancellation, privacy redaction, and truthful coverage reporting.
- No production label until event provenance, sensor-health reporting, retention controls, and analyst review are implemented and tested.

## Future sequence

1. Read-only channel discovery and sensor-health report.
2. Bounded event query with stable normalized records and source references.
3. Process/file/network timeline correlation and explainable rules.
4. Case export with redaction, manifest, and evidence integrity metadata.
5. Optional alerting with rate limits and human review.
6. Only later, separately reviewed, reversible response integrations.
