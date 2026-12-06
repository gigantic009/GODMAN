# GODMAN Offline Defensive Playbook CLI

The CLI exposes the merged defensive playbook library without starting the full
assistant or requiring an AI API key. Run commands from the repository root.

## Commands

```powershell
python -m jarvis.playbook_cli search "SSRF redirect"
python -m jarvis.playbook_cli search "authentication session" --limit 10
python -m jarvis.playbook_cli list
python -m jarvis.playbook_cli policy
```

The output is JSON on standard output for scripting. Search exits with status 0
when matches are returned and status 1 when no entries match. Argument parsing
errors use argparse's nonzero status.

## Import setup

The repository's CI and tests set `PYTHONPATH=src`. For a local shell, use:

```powershell
$env:PYTHONPATH = "src"
python -m jarvis.playbook_cli search "SSRF"
```

## Safety boundary

This CLI is an offline reference and retrieval interface. It does not fetch
references, scan live hosts or networks, execute payloads, or alter endpoint
settings. Playbook content is guidance and must be validated against the
authorized environment. A search match is not a finding that a vulnerability
exists.
