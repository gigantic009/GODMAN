# GODMAN Offline Evidence Triage CLI

Run from the repository root with the project source directory available on
`PYTHONPATH` (the test workflow sets this automatically):

```powershell
$env:PYTHONPATH = "src"
python -m jarvis.evidence_cli .\sample-evidence.json
```

Input must be a UTF-8 JSON array of evidence objects. Each object may contain
only the fields accepted by `jarvis.evidence_triage.Evidence`. The CLI caps
the input file at 5 MiB and records at 10,000. Output is a JSON report on
stdout. Exit status is 0 when every record validates, 1 when the report
contains rejected records, and 2 for input/schema/processing errors.

This command processes only evidence supplied by the analyst. It does not
collect telemetry, scan hosts or networks, inspect assets, fetch references,
or perform remediation. A `verified` flag is caller-supplied and is not
independently authenticated. Priority and risk score are heuristic triage aids,
not CVSS, a calibrated probability, or proof of exploitability. Confirm
observations and impact independently before taking action.
