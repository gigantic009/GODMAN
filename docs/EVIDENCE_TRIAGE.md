# Evidence-Based Security Finding Triage

GODMAN's evidence triage module turns analyst-supplied security observations into a consistent, JSON-friendly prioritized report.

## Scope

This is a local analysis utility. It does not scan a website, network, endpoint, or repository. It only assesses structured evidence passed to it by a caller. A score does not prove exploitability and is not CVSS.

## Example

```python
from jarvis.evidence_triage import Evidence, triage_evidence, build_report

finding = Evidence(
    finding_type="missing security header",
    asset="demo.local",
    observation="Strict-Transport-Security absent on HTTPS response",
    evidence_ref="fixture:response-001",
    severity="medium",
    confidence="high",
    exposure="internet",
    remediation="Configure HSTS after validating HTTPS coverage.",
    verified=True,
)
print(triage_evidence(finding))
print(build_report([finding]))
```

## Output

- Input validation errors instead of crashes on malformed records.
- Finding type, asset, observation, evidence reference and remediation.
- Severity, confidence and exposure inputs.
- Transparent heuristic risk score and priority label.
- Verified/unverified evidence label and limitations.
- Sorted report, rejected-record count and explicit scope note.

## Safety and accuracy

The score is an internal triage heuristic, not a CVSS score or calibrated probability. Analyst-supplied severity, confidence and exposure can be wrong. Reports must retain the observation and evidence reference and be independently reviewed before remediation decisions.
