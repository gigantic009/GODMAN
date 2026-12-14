# Offline Investigation CLI

GODMAN's offline investigation CLI composes the existing event-correlation, evidence-triage, and defensive-playbook lookup modules into one JSON report. It analyzes **only data supplied by the analyst**.

## Run from a source checkout

From the repository root, with the project's Python environment active:

```powershell
$env:PYTHONPATH = "src"
python -m jarvis.investigation_cli .\case.json --window-seconds 900
```

The command writes the report JSON to standard output and safe diagnostics to standard error. It does not make network requests, collect telemetry, scan a target, execute supplied payloads, authenticate evidence, or perform remediation.

## Input format

The file must be UTF-8 JSON with exactly two top-level arrays: `events` and `observations`.

```json
{
  "events": [
    {
      "timestamp": "2026-12-12T10:00:00+05:30",
      "host": "workstation-01",
      "category": "authentication",
      "source": "local-log",
      "event_id": "evt-001"
    }
  ],
  "observations": [
    {
      "finding_type": "firewall review",
      "asset": "workstation-01",
      "observation": "Inbound policy requires analyst review",
      "evidence_ref": "case:001",
      "severity": "medium",
      "confidence": "low",
      "exposure": "internal",
      "remediation": "Review the approved local firewall baseline.",
      "verified": false
    }
  ]
}
```

Event objects accept only `timestamp`, `host`, `category`, `source`, and `event_id`. Timestamp, host, and category must be non-empty strings; timestamps must be ISO-formatted and include a timezone. Optional source and event ID fields default inside the correlation module when omitted.

Observation fields map to the `Evidence` dataclass: `finding_type`, `asset`, `observation`, `evidence_ref`, `severity`, `confidence`, `exposure`, `remediation`, and `verified`. Triage validates their values; invalid observations are reported as rejected evidence rather than treated as verified findings.

## Resource bounds and exit codes

- Input file: 5 MiB maximum.
- JSON nesting: 64 levels maximum.
- Individual JSON keys/strings: 65,536 characters maximum.
- Events and observations: 10,000 records maximum per array.
- Correlation window: 1–86,400 seconds.
- Playbook guidance: at most 100 findings, with at most 3 matches per finding.

| Exit code | Meaning |
|---|---|
| 0 | Report produced; no evidence records rejected by triage |
| 1 | Report produced; triage rejected one or more evidence records |
| 2 | Input, schema, window, or investigation error; no report emitted |

## Trust and interpretation

Correlation clusters are deterministic heuristic leads, not threat verdicts. Triage scores are prioritization aids, not CVSS scores or proof of exploitability. A caller-supplied `verified` flag is not cryptographically authenticated. Review original evidence, asset context, timestamps, and suggested playbooks before making response decisions.

This CLI is an offline composition layer, not a live collector, EDR, case-management system, or autonomous remediation agent.


## Input provenance digest

The JSON report includes `input_provenance` with the SHA-256 digest and byte length of the exact UTF-8 input file read by the CLI, plus the trust label `caller_supplied_unverified_bytes`. This lets an analyst later check whether a case file's bytes match those used to generate a report. A hash alone does **not** prove who created the file, when it was collected, whether evidence is genuine, or whether the report itself was altered. For stronger chain-of-custody, preserve the original file and report in a protected store and use an independently controlled signature or evidence system.
