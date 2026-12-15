# Workspace File Creation: No-Overwrite Guarantee

## Threat addressed

The workspace file-creation helper previously checked whether a target existed and then called `Path.write_text()`. Those are separate filesystem operations. Another process could create the target between the check and write, causing GODMAN to overwrite a file despite its documented create-only contract.

## Change

The helper now uses `os.open` with `O_CREAT | O_EXCL | O_WRONLY` after resolving and checking the target path. Exclusive creation asks the operating system to fail if the destination already exists, including a competing file creation between any earlier checks and the open call. `O_NOFOLLOW` is also used where the platform exposes it, and `O_BINARY` is included where needed for Windows.

The content type and 200 KB limit are checked before the file is created. Existing content is preserved on an already-existing target.

## Tests added

- Existing file remains byte-for-byte unchanged after a refused overwrite.
- Non-text content is rejected.
- Oversized content is rejected before creating a file.
- A workspace traversal attempt is rejected.

## Limitations

This narrows the target-file overwrite race; it does not eliminate all filesystem race conditions. Parent-directory components can still be changed concurrently by a process with filesystem access, and path resolution is not a complete defense against a hostile same-user process. Stronger containment would require directory-handle-relative operations and platform-specific safeguards (for example, Windows handle-based path validation / ACLs or POSIX `openat`-style traversal), plus integration testing on supported systems.

This change does not make GODMAN production-hardened or protect a workspace against an attacker who already controls the running user's account.
