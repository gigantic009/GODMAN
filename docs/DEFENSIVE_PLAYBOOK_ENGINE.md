# Offline Defensive Playbook Engine

## Status

Implemented as an offline Python module in `src/jarvis/defensive_playbooks.py`. It provides curated defensive playbook guidance, keyword search, corpus metadata validation, and content hashing. It does not scan networks, execute payloads, fetch remote sources, or claim to detect vulnerabilities in live systems.

## Usage

From the repository root in the configured Python environment:

```python
from jarvis.defensive_playbooks import (
    list_playbooks, search_playbooks, CorpusEntry,
    validate_corpus_entry, hash_test_corpus, corpus_policy,
)

# Search the built-in guidance
for playbook in search_playbooks("SSRF redirect"):
    print(playbook["title"], playbook["remediation"])

# Validate metadata for a benign local fixture dataset
entry = CorpusEntry(
    name="synthetic-inputs.txt",
    category="input-validation",
    source="local:fixture-suite",
    sha256=hash_test_corpus(b"harmless test markers"),
    size_bytes=len(b"harmless test markers"),
    allowed_use="local-fixture-only",
    reviewed=True,
)
print(validate_corpus_entry(entry))
print(corpus_policy())
```

## Included defensive playbook families

XSS, SQL injection, SSRF, path traversal, broken access control/IDOR, unsafe file uploads, authentication/session security, and API input/resource validation.

Each playbook includes a summary, indicators, defensive controls, harmless local validation approach, remediation, references and a confidence limitation.

## Corpus metadata policy

The validator only accepts defensive categories: URL/path tests, input validation, protocol parser tests, synthetic secret detection, and fuzz seeds. Entry size is capped at 5 MiB. Credential-attack datasets and arbitrary execution use are excluded. The module validates metadata and hashes bytes; it does not parse or execute dataset contents.

## Security limitations

- Built-in content is starter guidance, not a full research crawler or continuously updated advisory database.
- Keyword search is lexical, not semantic.
- A safe local validation suggestion is not a scan result or proof of exploitability.
- Corpus metadata validation does not make unknown data trustworthy; future readers/runners must still enforce isolation, scope and resource controls.
- Before connecting a playbook to any active scanner, require explicit target authorization, allow-listing, rate/time limits, a preview, user approval, evidence logging and a cancellation path.

## Verification

Run:

```powershell
python -m unittest tests.test_defensive_playbooks -v
python -m unittest discover -s tests -v
python -m compileall -q src run.py
```

The new unit tests cover built-in structure, search relevance, metadata acceptance/rejection, filename and size limits, deterministic hashing, and explicit no-network/no-execution policy.
