"""Exact-action, process-local, single-use approval grants.

This is an enforcement primitive, not owner authentication or a persistent trust root.
The caller must supply a trusted approval callback and invoke consume immediately
before the protected operation, with no mutation between consumption and execution.
"""
from __future__ import annotations

import hashlib
import json
import math
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable


class ApprovalDenied(PermissionError):
    """Approval was declined, expired, altered, or already consumed."""


@dataclass(frozen=True)
class ApprovalGrant:
    token: str
    action_digest: str
    expires_at: float


class OneTimeActionApprovals:
    """Bind a short-lived grant to actor/tool/target/args/risk/policy version."""

    def __init__(self, confirm: Callable[[dict[str, Any]], bool], *, ttl_seconds: float = 60.0,
                 clock: Callable[[], float] = time.monotonic, max_pending_grants: int = 10000):
        if not callable(confirm):
            raise TypeError("confirm must be callable")
        if not math.isfinite(ttl_seconds) or not 1 <= ttl_seconds <= 300:
            raise ValueError("ttl_seconds must be between 1 and 300")
        if isinstance(max_pending_grants, bool) or not isinstance(max_pending_grants, int) or not 1 <= max_pending_grants <= 100000:
            raise ValueError("max_pending_grants must be an integer between 1 and 100000")
        if not callable(clock):
            raise TypeError("clock must be callable")
        self._confirm = confirm
        self._ttl = ttl_seconds
        self._clock = clock
        self._max_pending_grants = max_pending_grants
        self._grants: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _canonical_action(*, actor: str, tool: str, target: str, arguments: dict[str, Any],
                         risk: str, policy_version: str) -> tuple[dict[str, Any], str]:
        fields = {"actor": actor, "tool": tool, "target": target, "risk": risk,
                  "policy_version": policy_version, "arguments": arguments}
        for key in ("actor", "tool", "target", "risk", "policy_version"):
            value = fields[key]
            if not isinstance(value, str) or not value or value != value.strip():
                raise ValueError(f"{key} must be a non-empty, unpadded string")
        if not isinstance(arguments, dict):
            raise TypeError("arguments must be a JSON object")
        try:
            encoded = json.dumps(fields, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False, allow_nan=False)
            decoded = json.loads(encoded)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("action is not valid bounded JSON") from exc
        if decoded != fields:
            raise ValueError("action serialization changed its representation")
        if len(encoded.encode("utf-8")) > 65536:
            raise ValueError("action exceeds 64 KiB")
        return decoded, hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def request(self, *, actor: str, tool: str, target: str, arguments: dict[str, Any],
                risk: str, policy_version: str) -> ApprovalGrant:
        action, digest = self._canonical_action(actor=actor, tool=tool, target=target,
                                                arguments=arguments, risk=risk,
                                                policy_version=policy_version)
        # Confirmation sees a detached, canonical representation, not caller-owned data.
        if not self._confirm(json.loads(json.dumps(action))):
            raise ApprovalDenied("owner declined the exact action")
        expiry = self._clock() + self._ttl
        token = secrets.token_urlsafe(32)
        with self._lock:
            now = self._clock()
            # Expired grants are reclaimed before capacity is evaluated.
            self._grants = {key: value for key, value in self._grants.items() if value[1] > now}
            if len(self._grants) >= self._max_pending_grants:
                raise ApprovalDenied("pending approval capacity reached")
            self._grants[token] = (digest, expiry)
        return ApprovalGrant(token=token, action_digest=digest, expires_at=expiry)

    def consume(self, token: str, *, actor: str, tool: str, target: str,
                arguments: dict[str, Any], risk: str, policy_version: str) -> None:
        if not isinstance(token, str) or not token:
            raise ApprovalDenied("invalid approval token")
        # Atomically remove first: every token is single-use, including failed attempts.
        with self._lock:
            grant = self._grants.pop(token, None)
        if grant is None:
            raise ApprovalDenied("unknown or already consumed approval")
        expected_digest, expiry = grant
        if self._clock() >= expiry:
            raise ApprovalDenied("approval expired")
        _, actual_digest = self._canonical_action(actor=actor, tool=tool, target=target,
                                                  arguments=arguments, risk=risk,
                                                  policy_version=policy_version)
        if not secrets.compare_digest(expected_digest, actual_digest):
            raise ApprovalDenied("approved action does not match execution request")
