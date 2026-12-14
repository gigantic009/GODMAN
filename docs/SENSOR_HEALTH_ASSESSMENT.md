# Defensive sensor-health assessment contract

## Purpose

GODMAN must distinguish **no detections** from **no reliable data**. This contract provides a pure, offline assessment primitive for collector metadata, so future Windows adapters can expose freshness and collection failures consistently.

Microsoft Defender for Endpoint's own device-health reporting distinguishes active, inactive, impaired-communication, and missing-sensor-data conditions. GODMAN's local contract is deliberately simpler and does not claim parity with Microsoft's cloud telemetry or licensing-dependent health reports.

References:
- Microsoft, [Check service health at Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/check-sensor-status)
- Microsoft, [Sensor health and OS report](https://learn.microsoft.com/en-us/defender-endpoint/device-health-sensor-health-os)
- Microsoft, [Defender Antivirus event IDs and error codes](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)

## States

- `healthy`: enabled source reports a recent successful collection.
- `degraded`: source disabled or collector reports failure.
- `stale`: last reported success exceeds the configured freshness window.
- `unknown`: no success timestamp, future timestamp, or insufficient evidence.

Aggregate coverage is conservative: an empty source list is `unknown`; degraded, stale, or unknown inputs prevent an overall healthy result. It is a status summary, not a security verdict.

## Data contract

Each observation contains a source label, enabled flag, optional timezone-aware last-success timestamp, and optional latest collection outcome. The assessment returns a bounded reason code and age in seconds, not raw exception text or event payloads.

## Safety and limitations

- The module does not access Windows APIs, query Defender, subscribe to events, or run a background service.
- Timestamps and collection outcomes are caller-supplied and are not authenticated.
- `healthy` means only that metadata reports a recent success; it does not attest sensor integrity, completeness, or absence of tampering.
- Collectors should avoid secrets and sensitive event content in these metadata records.
- Windows adapter, service-status, event-channel, clock-skew, persistence, and disposable-VM tests are required before production claims.
- This is an incremental foundation; no existing endpoint capability is marked production-ready by adding it.
