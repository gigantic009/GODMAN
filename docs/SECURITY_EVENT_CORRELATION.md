# GODMAN Security Event Correlation

## Scope

The correlation primitive analyzes caller-supplied structured event records offline. It does not collect telemetry, contact hosts, query a reputation service, declare compromise, or perform response actions. A cluster is a triage lead for analyst review.

## Correlation contract

- Events must carry a parseable timestamp, a non-empty host identity, and a non-empty category.
- Naive timestamps are interpreted as UTC; aware timestamps are normalized to UTC.
- Correlation is host-isolated and uses a bounded time window.
- A candidate cluster requires at least two distinct categories.
- Input is capped at 10,000 events per invocation.
- Host, category, source and event-ID fields have explicit size limits. Oversized identity values are rejected rather than truncated, because truncation can merge distinct hosts/categories or alias evidence identifiers.
- Extra event payload fields are discarded; output contains only a bounded allow-listed summary.
- Risk and confidence are deterministic heuristics, not calibrated probabilities, CVSS scores, or a compromise verdict.

## Validation before operational use

Run the focused test module and the full repository CI matrix. Use synthetic positive, benign negative, interleaved-host, duplicate, malformed-time, boundary-window, oversized-identity and resource-limit fixtures. Before wiring to native collectors, validate field mappings, host identity stability, timezone semantics, telemetry coverage, privacy minimization and sensor health on an isolated test system.

## Integration boundary

The correlation primitive is not yet connected to live Windows event collection or the analyst CLI. Any future integration must preserve source provenance and evidence references, separate severity from confidence and coverage, and keep AI-generated explanations advisory. Response actions must be separately authorized by deterministic policy and, for high-impact operations, explicit human approval.
