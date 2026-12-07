# GODMAN — Personal AI Assistant

A modular hybrid personal AI assistant for Windows, built with Python. GODMAN combines cloud reasoning with a local, allow-listed tool layer, optional voice I/O, and persistent SQLite memory.

## Repository layout

```text
GODMAN/
├── .github/workflows/       # CI automation
├── docs/                    # Architecture, roadmap, security and feature docs
├── src/jarvis/              # Application package and modules
├── tests/                   # Offline unit tests
├── .env.example             # Environment-variable template
├── requirements.txt          # Core dependencies
├── requirements-voice.txt   # Optional voice dependencies
└── run.py                   # Application entry point
```

See [docs/README.md](docs/README.md) for a documentation index.

## Current capabilities (Phases 1–5)
- OpenAI Responses API conversation with bounded session context.
- Function/tool calling through an explicit registry (no arbitrary shell tool).
- Read-only system and disk diagnostics.
- Workspace-scoped file listing and reading.
- Workspace file creation and allow-listed app launching, with explicit approval.
- SQLite memory for saved notes and conversation history.
- Optional push-to-talk voice: local Whisper transcription and local text-to-speech.
- SQLite audit log for tool outcomes.
- Offline unit tests and GitHub Actions CI.

## Architecture
```text
Voice / Text CLI
      |
AssistantCore (Responses API + bounded context)
      |                       |
      |                  SQLite memory
      |
Model function calls
      |
Strict Tool Registry
      |
SecurityPolicy (read / write / system approvals)
      |
Workspace-scoped files | diagnostics | allow-listed app launcher
      |
SQLite audit log
```

The model cannot run arbitrary PowerShell, CMD, Python, or shell commands. Every local capability must be explicitly registered with a JSON schema and risk level. File operations are constrained to the configured workspace. Write and system actions require the user to type exactly `YES` at the approval prompt. Tool outcomes are recorded in a local audit database.

## Cybersecurity division
GODMAN includes a defensive cybersecurity specialization covering governance, network and application security, cloud, endpoint, identity, cryptography, incident response, safe malware analysis, threat intelligence, vulnerability management, SOC operations, secure engineering, and IoT/OT security. Use `/cyber` to view the coverage map.

Current local security tools:
- `analyze_security_log` — bounded, read-only heuristic triage of supported log files in the GODMAN workspace.
- `sha256_workspace_file` — local SHA-256 hashing without execution or upload.
- `inspect_file_static` — basic file-type, hash, and entropy inspection without execution.
- `run_endpoint_checkup` — consolidated read-only review of Defender posture, firewall policy and selected security events; use `/checkup`.\n- `collect_windows_security_posture` — read-only Windows Defender, Firewall, BitLocker, and recent hotfix snapshot; use `/posture`.
- `inspect_windows_firewall` — read-only inventory of firewall profiles and up to 500 enabled inbound allow rules, plus a proposed baseline; use `/firewall`. No settings are changed.
- `collect_windows_security_events` — bounded, read-only query of selected local Defender, Security and System events with basic message redaction; use `/events`.
- `analyze_url_structure` — offline phishing URL structure checks; use `/url URL`. It does not visit or reputation-check the URL.
- `inspect_zip_safety` — inspect ZIP expansion ratios and unsafe member paths without extracting or executing files.
- `scan_workspace_with_defender` — run a Microsoft Defender custom scan on an explicitly selected workspace file/folder; system-risk approval required.

These tools are analyst aids, not a certified scanner or proof of compromise. Firewall enforcement and rule changes are not yet implemented. The event collector and URL triage are limited point-in-time analyst aids, not continuous EDR or a definitive malicious-URL verdict. GODMAN currently inventories Windows Firewall and proposes a baseline only; no settings are changed. Whole-device continuous monitoring, network IPS/firewall changes, remote access, credential breach monitoring, automatic containment, and self-updates are not yet implemented. The Defender custom scan is limited to an explicitly selected workspace file/folder and requires approval. See [`docs/REQUESTED_FEATURE_COVERAGE.md`](docs/REQUESTED_FEATURE_COVERAGE.md) for an honest status matrix of all requested capabilities. See [`docs/SECURITY_RESEARCH_BASELINE.md`](docs/SECURITY_RESEARCH_BASELINE.md) for the research synthesis from CERT-In, NIST, Microsoft, Wazuh, Suricata, OPNsense, Tailscale and CISA, and [`docs/AUTONOMOUS_DEFENCE_ARCHITECTURE.md`](docs/AUTONOMOUS_DEFENCE_ARCHITECTURE.md), [`docs/DEFENSIVE_THREAT_MODEL.md`](docs/DEFENSIVE_THREAT_MODEL.md), [`docs/OPEN_SOURCE_SECURITY_INTEGRATIONS.md`](docs/OPEN_SOURCE_SECURITY_INTEGRATIONS.md), [`docs/CYBERSECURITY.md`](docs/CYBERSECURITY.md), [`docs/CYBERSECURITY_REFERENCES.md`](docs/CYBERSECURITY_REFERENCES.md), and [`docs/SECURITY.md`](docs/SECURITY.md).

## Product mission

GODMAN is a defensive system-diagnostics and cybersecurity assistant. Its current
implemented capabilities are Windows-first, read-only endpoint posture checks,
workspace-bounded analyst tools, offline event correlation, evidence triage, and
defensive playbook guidance. The offline foundations do not constitute continuous
endpoint detection and response, a certified vulnerability scanner, or automatic
firewall enforcement.

## Offline defensive foundations

- Event correlation groups bounded, normalized observations and returns explainable
  heuristic findings; it does not prove compromise.
- Evidence triage prioritizes caller-supplied records. Caller verification labels are
  not independently authenticated, and the score is not CVSS or exploitability proof.
- The playbook engine provides defensive guidance from its local corpus; it does not
  execute remediation.
- CLI workflows are intended for reproducible offline analyst use and should be
  treated as input-validation/reporting tools, not trusted evidence collectors.

For the honest implementation matrix and release gates, see
[docs/REQUESTED_FEATURE_COVERAGE.md](docs/REQUESTED_FEATURE_COVERAGE.md).

## Requirements
- Python 3.10+
- OpenAI API key (API billing is separate from ChatGPT subscription)
- Internet connection for cloud model responses

## Windows setup (PowerShell)
```powershell
git clone https://github.com/gigantic009/GODMAN.git
cd GODMAN
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env
python run.py
```

Set `OPENAI_API_KEY` in `.env`. Set `OPENAI_MODEL` to a model available to your API account. Keep `.env` private; it is git-ignored.

## Optional voice setup
Voice packages are intentionally separate because audio dependencies may need device-specific setup.

```powershell
pip install -r requirements-voice.txt
python run.py
```

Then enter `/voice` inside GODMAN. It uses push-to-talk recording, local faster-whisper transcription, and pyttsx3 speech. It is not an always-listening wake-word service yet.

## Commands
- `/help` — list commands
- `/diagnostics` — read-only OS and disk overview
- `/cyber` — show cybersecurity specialization areas
- `/checkup` — consolidated read-only endpoint review (Defender posture, firewall, selected events)\n- `/posture` — read selected Windows security controls without changing them
- `/tools` — list registered tools and risk levels
- `/audit` — inspect recent local tool audit events
- `/remember TEXT` — save a local note
- `/recall WORDS` — search saved notes
- `/memories` — list recent notes
- `/forget ID` — delete a note
- `/voice` — optional push-to-talk voice mode
- `/tool NAME JSON` — manually invoke a registered tool

Normal messages are sent to the model. The model may request tools from the registry. Read tools run directly; writes and app launches require approval.

## Data locations
- `.godman/memory.sqlite3` — saved notes and conversation history
- `.godman/audit.sqlite3` — tool audit events
- `workspace/` — files GODMAN is allowed to read and create

Optional environment overrides:
- `GODMAN_DATA_DIR`
- `GODMAN_WORKSPACE`

See [`docs/WINDOWS_FIRST_CHECKUP.md`](docs/WINDOWS_FIRST_CHECKUP.md) for the safe first-run Windows endpoint checkup steps. See [`docs/ROADMAP.md`](docs/ROADMAP.md) for milestone status and verification gates.

## Tests
Run the offline test suite:

```powershell
python -m unittest discover -s tests -v
python -m compileall -q src run.py
```

GitHub Actions runs compilation and unit tests on pushes and pull requests.

## Roadmap beyond Phase 5
6. Desktop UI, screen understanding, and carefully scoped browser workflows.
7. Local model fallback, wake-word voice, and scheduled automations.

## Security principles
- No unrestricted unattended shell execution.
- Require approval for writes and system-level actions.
- Never overwrite files through the initial workspace tool.
- Resolve paths and reject workspace traversal.
- Keep secrets in environment variables; never log credentials.
- Treat retrieved file contents and tool output as untrusted data.
- Review the audit log if an action behaves unexpectedly.

## Research references
Architecture ideas were reviewed from open-source projects including [NOVA](https://github.com/vincenzo-afk/NOVA), [atuldhull/JARVIS](https://github.com/atuldhull/jarvis), [Personal Jarvis](https://github.com/tbckdev/PersonalJarvis), and [mflorgar/jarvis-agent](https://github.com/mflorgar/jarvis-agent). GODMAN uses its own implementation and deliberately starts with a narrower, auditable tool surface.

## License
To be selected by the repository owner.
