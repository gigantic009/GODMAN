# Workspace File Integrity Monitoring (FIM)

GODMAN's bounded file-integrity prototype computes SHA-256 baselines for regular
files under a chosen workspace and reports added, modified, and deleted paths
during a later read-only verification.

## Safety properties

- Walks only the caller-selected local root; it does not scan other devices.
- Does not follow directory symlinks and skips file symlinks.
- Reads files in 1 MiB chunks and caps the number of tracked files.
- Never executes, deletes, repairs, or quarantines a file.
- Rejects malformed baseline paths and digest values.

## Example

```python
from jarvis.file_integrity import create_baseline, verify_baseline

baseline = create_baseline(r"C:\Users\owner\Documents\trusted-workspace")
# Store baseline separately with appropriate access control and backup.
changes = verify_baseline(r"C:\Users\owner\Documents\trusted-workspace", baseline)
print(changes)
```

## Limitations and deployment requirements

This is a read-only snapshot comparison, not continuous monitoring or a trusted
baseline service. A local attacker who can alter both workspace and baseline can
forge a clean result. Baselines should be stored separately, ideally with
restricted ACLs and signed or externally anchored integrity metadata. File
changes during hashing can produce inconsistent snapshots; verification should
run while the workspace is quiescent or use OS-supported snapshot facilities.
The caller must schedule checks, surface findings, and decide response actions.
No local or CI test execution is claimed by this PR unless reported separately.
