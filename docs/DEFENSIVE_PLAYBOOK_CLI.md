# GODMAN Defensive Playbook CLI

The playbook library can now be used directly from the Python package without starting the full AI assistant or configuring an API key.

From the repository root, activate the project environment and run:

```powershell
python -m jarvis.playbook_cli list
python -m jarvis.playbook_cli search "SSRF redirect"
python -m jarvis.playbook_cli search "SQL injection" --limit 3
python -m jarvis.playbook_cli policy
```

The CLI returns JSON for scripting and analyst workflows. Search is offline and uses built-in curated guidance. A result includes the topic summary, indicators, defensive controls, safe local validation guidance, remediation, references and a confidence note.

## What this does not do

- It does not assess a live host or website.
- It does not execute payloads or send network traffic.
- It does not fetch or update external research automatically.
- It does not provide a vulnerability verdict for a target.

Use the guidance to support code review, secure configuration checks and controlled local lab testing. Verify applicability to the target software version and environment.

## Testing

```powershell
python -m unittest tests.test_defensive_playbooks -v
python -m unittest tests.test_playbook_cli -v
python -m unittest discover -s tests -v
```
