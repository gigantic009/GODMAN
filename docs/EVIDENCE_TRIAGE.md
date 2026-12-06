# GODMAN Evidence Triage

This module prioritizes structured observations supplied by an analyst or upstream
defensive detector. It does not collect evidence, scan assets, or determine that
a vulnerability exists on its own.

## Python API

Set `PYTHONPATH=src` from the repository root:

```python
from jarvis.evidence_triage import Evidence, triage_evidence, build_report

item = Evidence(
    finding_type="missing security header",
    asset="demo.local",
    observation="Strict-Transport-Security absent on HTTPS response",
    evidence_ref="fixture:response-001",
    severity="medium",
    confidence="high",
    exposure="internet",
    remediation="Configure HSTS after confirming HTTPS coverage.",
    verified=True,
)
result = triage_evidence(item)
report = build_report([item])
```

## Trust and limitations

- Validation rejects malformed records; reports retain rejected input counts.
- Reports sort deterministically by heuristic score, asset and finding type.
- The score is a prioritization aid, not CVSS, calibrated probability, or proof of exploitability.
- `verified` labels the supplied observation; it does not independently verify the source.
- A caller must preserve evidence provenance and assess asset context, impact and scope.
- Reports are bounded to 10,000 records; fields are capped at 4,000 characters.
- This module performs no network access, endpoint collection, repository scan or response action.

Run `python -m unittest tests.test_evidence_triage -v` and full test discovery before integration.
