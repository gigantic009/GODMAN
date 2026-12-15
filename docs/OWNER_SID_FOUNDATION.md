# Windows Owner SID Comparison — Foundation Prototype

## Purpose
Provides a small, fail-closed primitive to compare a configured Windows owner
SID with the current process token's user SID. This is groundwork for GODMAN's
owner-trust capability, not a complete authority system.

## API
- `current_windows_user_sid()`: reads the user SID from the current Windows
  process token using Windows APIs.
- `assert_current_owner(expected_sid, current_sid=None)`: validates SID format,
  compares identities, raises `OwnerIdentityError` on mismatch, and returns the
  matching normalized SID. The injectable current SID is intended for tests only.

## Critical limitations
- The module does not securely bootstrap or persist the expected owner SID.
- It does not protect configuration with Windows ACLs, DPAPI, signatures, or an
  external trust anchor.
- It does not authenticate a person beyond the OS account token available to
  this process; a process running under the same account may satisfy the check.
- It is not yet wired into GODMAN's tool execution, UI, service, or recovery path.
- It does not prevent a privileged local attacker from replacing GODMAN or its
  configuration.
- Windows API behavior must be validated on supported Windows versions and
  architectures before relying on this for enforcement.

## Tests
The standard-library tests inject SIDs and cover match, mismatch, malformed
configured SID, malformed current SID, and avoiding platform lookup in unit
tests. Windows integration tests still need to run on a disposable Windows VM.

## Release gate
Do not describe owner trust as implemented until protected first-run enrollment,
owner-only recovery, runtime enforcement at every privileged boundary, tamper
resistance, and Windows integration/abuse tests are completed.


## Windows API pointer-width hardening follow-up
The Windows API calls now declare explicit `ctypes` argument and return types. This avoids
ctypes' default `c_int` return handling for pointer-sized handles on 64-bit Windows.
This source correction still requires execution on supported Windows runners/VMs; injected
SID unit tests do not exercise token acquisition, native structure layout, or handle cleanup.
