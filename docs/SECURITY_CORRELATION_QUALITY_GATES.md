# GODMAN Security Correlation — Design and Acceptance Gates

Status: design baseline; implementation and integration are not implied by this document.

## Product objective

Turn point-in-time Windows security events and future adapter telemetry into evidence-backed incident candidates, not unqualified “AI says malware” alerts. Correlation must be deterministic and explainable; an LLM may summarize evidence or suggest investigative pivots, but must not invent events, alter scores, authorize tools, or trigger response actions.

## Research synthesis

- Wazuh demonstrates event normalization, rule-driven detection, correlation windows, ATT&CK mapping, and testing rules against representative logs. Adopt the test-before-promotion discipline and explicit event fields; do not assume Wazuh rules or backend services are present in GODMAN.
- Sigma-style detection engineering favors structured conditions and mapped fields. GODMAN should validate event schemas and rule inputs at ingestion, rejecting unknown or malformed fields rather than silently matching arbitrary raw text.
- OWASP agent security guidance emphasizes structured audit records for tool calls, authorization, approval identifiers, outcomes, policy versions, and abnormal behavior. Keep authorization in deterministic policy code, independent of model reasoning.
- MITRE ATT&CK mappings are useful investigation context, not proof that an adversary performed a technique. Label mappings as hypotheses and cite the matching rule/evidence.

Sources:
- Wazuh rule testing: https://documentation.wazuh.com/current/user-manual/ruleset/testing.html
- Wazuh event and ATT&CK context: https://documentation.wazuh.com/current/user-manual/ruleset/mitre.html
- Sigma rule structure and validation: https://wazuh.github.io/wazuh-indexer-plugins/ref/modules/ruleset-management/rules.html
- OWASP AI Agent Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
- MITRE ATT&CK: https://attack.mitre.org/

## Event contract

Each normalized event should contain only bounded, validated fields:
- stable event ID or deterministic fingerprint;
- source/provider and schema version;
- event timestamp in timezone-aware UTC;
- host/device identity and event category;
- validated event type and severity, where available;
- selected normalized indicators (e.g. process, account, source address) with explicit provenance;
- source record reference or privacy-safe evidence digest;
- collection time, parser version, and trust/quality flags.

Do not store raw command lines, full messages, credentials, tokens, or user documents by default. Redaction must happen before persistence and before model context construction. Invalid timestamps, oversized values, unknown categories, and conflicting identities should be rejected or quarantined with a safe reason—not coerced into a detection.

## Correlation semantics

1. Group only within an explicit tenant/device scope; never correlate across hosts merely because timestamps or usernames match.
2. Use event-time windows with configurable, bounded maximums; handle late/out-of-order events deterministically.
3. Deduplicate by source ID when trustworthy, otherwise by a documented normalized fingerprint and bounded retention.
4. Correlation rules declare required event categories, field joins, window, exclusions, and rule version. Avoid generic “two different event types = attack” logic in production.
5. Each candidate records matched event IDs, rule ID/version, time span, host scope, excluded/weak evidence, and a human-readable reason.
6. Suppression and rate limits must be visible and auditable; never silently discard high-value evidence.
7. A candidate is an investigation lead, not a verdict. Clearly distinguish observed facts, rule inference, and analyst/LLM hypotheses.

## Risk and confidence

Keep risk and confidence separate:
- **Risk** estimates potential impact/urgency from validated rule severity, asset context, and behavior.
- **Confidence** estimates evidence strength: source reliability, schema validity, event diversity, rule specificity, and corroboration.
- Show the factors and evidence behind both. Avoid false precision: use bounded categories or documented heuristic scores, not unexplained decimal probabilities.
- Missing telemetry lowers confidence and creates a sensor-health note; it must not be treated as proof of safety.
- ATT&CK tags and threat-intel matches require source/version/freshness metadata and should not independently establish maliciousness.

## Safe analyst workflow

1. Collect only explicitly enabled telemetry with a visible scope and retention policy.
2. Normalize, validate, redact, and fingerprint locally.
3. Apply versioned deterministic rules and correlation.
4. Persist a minimal evidence bundle and append audit metadata.
5. Present a timeline, matched evidence, confidence, risk factors, uncertainty, and suggested read-only pivots.
6. LLM may summarize the bundle using a strict output schema; validate its claims against evidence IDs and mark unsupported claims invalid.
7. Response actions remain proposals with dry-run, least privilege, explicit owner confirmation, rollback/recovery plan, and post-action verification.

## Test-before-promotion gates

Every rule and parser needs synthetic positive, negative, boundary, malformed, duplicate, out-of-order, cross-host, timezone, resource-limit, and redaction fixtures. Add adversarial benign cases to measure false positives. Track:
- precision/false-positive rate on a versioned fixture set;
- recall on known synthetic attack sequences;
- latency and memory under bounded event bursts;
- dropped/rejected event counts and sensor health;
- reproducibility of findings from the same inputs and rule version;
- evidence completeness and secret leakage checks.

Do not label a detector production-ready until its fixtures, threshold rationale, limitations, performance budget, and CI results are documented. No automatic containment is allowed from an LLM-generated conclusion.

## Incremental roadmap

- [ ] Define and validate a versioned normalized event schema.
- [ ] Add deterministic, host-scoped correlation rules with explicit joins/windows.
- [ ] Produce evidence-linked findings and human-readable timelines.
- [ ] Add separate risk/confidence factor explanations and sensor-health reporting.
- [ ] Integrate with existing Windows event collection behind opt-in scope and retention.
- [ ] Add rule fixture harness and measurable false-positive/recall gates.
- [ ] Add analyst case export with evidence hashes and provenance.
- [ ] Add model summarization only after deterministic finding validation; keep it advisory.
