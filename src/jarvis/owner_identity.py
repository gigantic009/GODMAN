"""Windows account-SID comparison primitive for GODMAN's owner-trust foundation.

This is identity comparison only, not authentication or tamper-proof authorization.
"""
from __future__ import annotations

import ctypes
import re
from ctypes import wintypes

_SID_PATTERN = re.compile(r"^S-1-(?:\d+-){1,14}\d+$", re.IGNORECASE)
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1


class OwnerIdentityError(PermissionError):
    """The current Windows account does not match configured owner identity."""


def _validate_sid(value: str) -> str:
    if not isinstance(value, str) or not _SID_PATTERN.fullmatch(value.strip()):
        raise ValueError("Expected a canonical Windows SID string.")
    return value.strip().upper()


def current_windows_user_sid() -> str:
    """Return the current process token's user SID using Windows APIs."""
    if __import__("os").name != "nt":
        raise OSError("Windows user SID lookup is supported only on Windows.")

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)
    ):
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        buffer = ctypes.create_string_buffer(4096)
        returned = wintypes.DWORD()
        if not advapi32.GetTokenInformation(
            token, _TOKEN_USER, buffer, len(buffer), ctypes.byref(returned)
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        # TOKEN_USER begins with SID_AND_ATTRIBUTES; its first member is a SID pointer.
        sid_pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents
        sid_text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(sid_text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return _validate_sid(sid_text.value)
        finally:
            kernel32.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
    finally:
        kernel32.CloseHandle(token)


def assert_current_owner(expected_sid: str, *, current_sid: str | None = None) -> str:
    """Compare configured owner SID with current account SID; return matched SID.

    current_sid is injectable for tests and must not be supplied by untrusted
    runtime input in production. Secure storage and caller enforcement are
    separate responsibilities.
    """
    expected = _validate_sid(expected_sid)
    actual = _validate_sid(current_sid) if current_sid is not None else current_windows_user_sid()
    if actual != expected:
        raise OwnerIdentityError("Current Windows account SID does not match configured owner.")
    return actual
