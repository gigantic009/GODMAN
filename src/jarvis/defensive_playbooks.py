"""Offline, provenance-aware defensive security playbooks and safe corpus registry.

This module is deliberately data-only: it retrieves guidance and validates corpus
metadata, but never executes payloads, sends network traffic, or scans a target.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import re
from typing import Iterable


@dataclass(frozen=True)
class Playbook:
    playbook_id: str
    title: str
    category: str
    summary: str
    indicators: tuple[str, ...]
    defensive_controls: tuple[str, ...]
    safe_validation: tuple[str, ...]
    remediation: tuple[str, ...]
    references: tuple[str, ...]
    confidence_note: str = "Guidance only; validate against the actual environment."


_PLAYBOOKS = (
    Playbook(
        "web.xss.baseline", "Cross-site scripting (XSS) defensive review", "web",
        "Untrusted input reaches a browser execution context without context-aware output encoding.",
        ("unexpected script-capable markup in rendered output", "unsafe DOM sinks", "missing context-aware encoding"),
        ("Use framework auto-escaping; avoid unsafe HTML sinks; apply context-aware encoding; deploy a restrictive CSP as defense in depth."),
        ("In a local fixture, submit a harmless unique text marker and verify it is rendered as text, not interpreted as markup."),
        ("Encode output for its exact HTML, attribute, URL or JavaScript context; remove unsafe sinks; add regression tests."),
        ("https://owasp.org/www-community/attacks/xss/", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
    ),
    Playbook(
        "web.sqli.baseline", "SQL injection defensive review", "web",
        "Untrusted input is concatenated into a database query instead of being bound as data.",
        ("query construction by string concatenation", "dynamic SQL with untrusted values", "database errors exposed to users"),
        ("Use parameterized queries; allow-list identifiers that cannot be parameterized; use least-privilege database accounts."),
        ("Use a local test database and synthetic records; verify quote-like input remains a bound value and does not alter query structure."),
        ("Replace concatenated queries with prepared statements; suppress detailed database errors; add negative and regression tests."),
        ("https://owasp.org/www-community/attacks/SQL_Injection", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
    ),
    Playbook(
        "web.ssrf.baseline", "Server-side request forgery (SSRF) defensive review", "web",
        "A server fetches user-controlled destinations without sufficiently restricting destination, protocol or network reachability.",
        ("user-controlled URL fetched server-side", "redirects bypass destination checks", "access to internal or metadata address ranges"),
        ("Prefer destination allow-lists; restrict protocols; resolve and re-check IPs after redirects; block loopback, link-local and private ranges where not required; enforce egress policy."),
        ("Use a local mock HTTP service and synthetic addresses; verify disallowed destinations and redirect chains are rejected without reaching external hosts."),
        ("Use a constrained fetch service, robust URL/IP validation, egress controls, redirect limits and audit logging without secrets."),
        ("https://owasp.org/www-community/attacks/Server_Side_Request_Forgery", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
    ),
    Playbook(
        "web.path-traversal.baseline", "Path traversal and file inclusion defensive review", "web",
        "A user-controlled path can escape its intended directory or select unintended resources.",
        ("path joined with untrusted input", "missing canonical path containment check", "unexpected file reads from application routes"),
        ("Map external identifiers to fixed resources; canonicalize paths; enforce root containment; avoid user-controlled include paths."),
        ("Use a temporary fixture directory with harmless files; test normalized sibling paths and traversal-like inputs are rejected."),
        ("Resolve paths before access, enforce containment after canonicalization, use fixed resource maps and add boundary tests."),
        ("https://owasp.org/www-community/attacks/Path_Traversal", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
    ),
    Playbook(
        "web.access-control.baseline", "Broken access control / IDOR defensive review", "web",
        "A request can access another user's object because authorization is missing or tied only to a client-supplied identifier.",
        ("object ID accepted without server-side ownership check", "cross-user access in test fixtures", "authorization enforced only in UI"),
        ("Enforce authorization on every server-side object operation; use deny-by-default policies; log access decisions safely."),
        ("In a local fixture, create two synthetic users and records; confirm each user can access only their own records and permitted shared objects."),
        ("Add object-level authorization checks, policy tests and audit trails; never rely on obscured IDs as authorization."),
        ("https://owasp.org/www-project-top-ten/", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
    ),
    Playbook(
        "web.file-upload.baseline", "Unsafe file upload defensive review", "web",
        "Uploaded files are trusted based on client-controlled names or MIME headers without safe content handling.",
        ("extension-only validation", "client MIME type trusted", "uploads stored in executable web root"),
        ("Allow-list required types; inspect signatures; enforce size limits; generate server-side names; store outside web root; disable execution; scan where appropriate."),
        ("Use harmless synthetic files in a local fixture; verify mismatched extension/signature, oversized input and path-like names are rejected."),
        ("Validate content and size server-side, isolate storage, apply least privilege and test retrieval/serving behavior."),
        ("https://owasp.org/www-project-top-ten/", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
    ),
    Playbook(
        "web.auth-session.baseline", "Authentication and session security review", "web",
        "Authentication or session lifecycle controls may allow weak protection, fixation, replay or excessive session lifetime.",
        ("session ID unchanged across login", "missing cookie security attributes", "no rate limiting or session invalidation"),
        ("Use secure password hashing; MFA where appropriate; rate-limit authentication; rotate session IDs at privilege changes; set Secure, HttpOnly and appropriate SameSite attributes."),
        ("Use synthetic accounts in a local test environment; inspect cookie flags and verify logout, password reset and privilege change invalidate or rotate sessions."),
        ("Harden session lifecycle and cookies; implement account recovery safely; monitor authentication anomalies without storing credentials."),
        ("https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
    ),
    Playbook(
        "api.input-validation.baseline", "API input validation and resource abuse review", "api",
        "API inputs may bypass schema, authorization, size or resource constraints and trigger unsafe processing or excessive cost.",
        ("unbounded request bodies or arrays", "missing schema validation", "expensive operation lacks quotas"),
        ("Validate types and ranges; cap payload and collection sizes; enforce per-user quotas; use timeouts and bounded concurrency; authorize each operation."),
        ("Exercise a local API with malformed but harmless inputs and boundary-sized synthetic payloads; verify deterministic 4xx responses and resource limits."),
        ("Apply strict schemas, safe error messages, request limits, per-operation budgets and regression coverage."),
        ("https://owasp.org/www-project-api-security/", "https://github.com/HackTricks-wiki/hacktricks"),
    ),
)


@dataclass(frozen=True)
class CorpusEntry:
    name: str
    category: str
    source: str
    sha256: str
    size_bytes: int
    allowed_use: str
    reviewed: bool = False


_ALLOWED_CATEGORIES = {"url-path-test", "input-validation", "protocol-parser", "synthetic-secret-detection", "fuzz-seed"}
_MAX_CORPUS_BYTES = 5 * 1024 * 1024
_MAX_QUERY_CHARS = 4096
_MAX_QUERY_TERMS = 64
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def list_playbooks() -> list[dict]:
    """Return built-in reviewed defensive guidance as serializable records."""
    return [asdict(item) for item in _PLAYBOOKS]


def search_playbooks(query: str, limit: int = 5) -> list[dict]:
    """Search titles, IDs, categories, summaries and defensive text offline."""
    if not isinstance(query, str):
        raise TypeError("query must be a string")
    if len(query) > _MAX_QUERY_CHARS:
        raise ValueError(f"query exceeds {_MAX_QUERY_CHARS} characters")
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise TypeError("limit must be an integer")
    limit = max(1, min(limit, 20))
    terms = {term.lower() for term in re.findall(r"[a-z0-9.-]+", query.lower()) if len(term) > 1}
    if len(terms) > _MAX_QUERY_TERMS:
        raise ValueError(f"query contains more than {_MAX_QUERY_TERMS} distinct search terms")
    if not terms:
        return []
    scored = []
    for item in _PLAYBOOKS:
        haystack = " ".join((item.playbook_id, item.title, item.category, item.summary,
                             *item.indicators, *item.defensive_controls,
                             *item.safe_validation, *item.remediation)).lower()
        score = sum(2 if term in item.title.lower() or term in item.playbook_id.lower()
                    else 1 for term in terms if term in haystack)
        if score:
            scored.append((score, item))
    scored.sort(key=lambda pair: (-pair[0], pair[1].playbook_id))
    return [asdict(item) for _, item in scored[:limit]]


def validate_corpus_entry(entry: CorpusEntry) -> dict:
    """Validate corpus metadata and permitted category; does not open or execute data."""
    if not isinstance(entry, CorpusEntry):
        return {"valid": False, "errors": ["entry must be a CorpusEntry record"],
                "reviewed": False, "execution": "never", "network_activity": "never"}
    errors = []
    if not isinstance(entry.name, str) or not entry.name.strip() or len(entry.name) > 120 or "/" in entry.name or "\\" in entry.name:
        errors.append("name must be a short plain filename or dataset label")
    if not isinstance(entry.category, str) or entry.category not in _ALLOWED_CATEGORIES:
        errors.append("category is not on the defensive corpus allow-list")
    if not isinstance(entry.source, str) or not entry.source.startswith(("https://", "file://", "local:")):
        errors.append("source must identify HTTPS provenance or an explicitly local source")
    if not isinstance(entry.sha256, str) or not _SHA256_RE.fullmatch(entry.sha256):
        errors.append("sha256 must be exactly 64 hexadecimal characters")
    if isinstance(entry.size_bytes, bool) or not isinstance(entry.size_bytes, int) or entry.size_bytes < 0 or entry.size_bytes > _MAX_CORPUS_BYTES:
        errors.append(f"size_bytes must be between 0 and {_MAX_CORPUS_BYTES}")
    if not isinstance(entry.allowed_use, str) or entry.allowed_use not in {"local-fixture-only", "offline-parser-tests", "defensive-pattern-matching"}:
        errors.append("allowed_use must be a recognized defensive-only use")
    if not isinstance(entry.reviewed, bool):
        errors.append("reviewed must be a boolean")
    return {"valid": not errors, "errors": errors, "reviewed": entry.reviewed if isinstance(entry.reviewed, bool) else False,
            "execution": "never", "network_activity": "never"}


def hash_test_corpus(data: bytes) -> str:
    """Compute a content digest for provenance; the data is never interpreted."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if len(data) > _MAX_CORPUS_BYTES:
        raise ValueError(f"Corpus data exceeds {_MAX_CORPUS_BYTES} bytes.")
    return hashlib.sha256(data).hexdigest()


def corpus_policy() -> dict:
    """Describe hard safety boundaries for any future corpus runner."""
    return {
        "mode": "metadata-and-hash-only",
        "allowed_categories": sorted(_ALLOWED_CATEGORIES),
        "max_entry_bytes": _MAX_CORPUS_BYTES,
        "network_targets": "not supported",
        "payload_execution": "not supported",
        "credential_attack_lists": "excluded",
        "recommended_scope": "synthetic local fixtures and offline parser tests",
    }
