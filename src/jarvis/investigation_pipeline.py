"""Bounded offline investigation orchestration for analyst-supplied data.

Composes event correlation, evidence triage, and defensive playbook retrieval.
It does not collect telemetry, authenticate evidence, scan targets, call external
services, or authorize remediation.
"""
from __future__ import annotations

import re
from typing import Any, Iterable

from .defensive_playbooks import search_playbooks
from .evidence_triage import Evidence, build_report
from .security_event_correlation import correlate_events

MAX_FINDINGS = 10_000
MAX_GUIDANCE_FINDINGS = 100
MAX_PLAYBOOKS_PER_FINDING = 3
MAX_QUERY_LENGTH = 4096
MAX_QUERY_TERMS = 64


def _bounded_playbook_query(text: str) -> str:
    """Keep playbook search within its character and distinct-term limits."""
    clipped = text[:MAX_QUERY_LENGTH]
    terms = []
    seen = set()
    for term in re.findall(r"[a-z0-9.-]+", clipped.lower()):
        if len(term) > 1 and term not in seen:
            seen.add(term)
            terms.append(term)
            if len(terms) == MAX_QUERY_TERMS:
                break
    return " ".join(terms)


def run_offline_investigation(
    events: Iterable[dict[str, Any]],
    observations: Iterable[Evidence],
    *,
    window_seconds: int = 900,
) -> dict[str, Any]:
    """Compose existing defensive analysis stages into one deterministic report.

    Events and observations are supplied by the caller. Correlation output is
    kept separate from evidence triage: a heuristic cluster is not automatically
    promoted to a finding, and no caller verification flag is authenticated.
    Playbook guidance is intentionally capped to bound repeated lookup work.
    """
    clusters = correlate_events(events, window_seconds=window_seconds)
    triage = build_report(observations)
    if triage["input_count"] > MAX_FINDINGS:
        raise ValueError(f"observations exceeds safety limit ({MAX_FINDINGS})")

    selected_findings = triage["findings"][:MAX_GUIDANCE_FINDINGS]
    guidance = []
    for finding in selected_findings:
        query = _bounded_playbook_query(
            f"{finding['finding_type']} {finding['observation']}"
        )
        matches = search_playbooks(query, limit=MAX_PLAYBOOKS_PER_FINDING)
        guidance.append({
            "finding_type": finding["finding_type"],
            "asset": finding["asset"],
            "playbooks": matches,
            "guidance_status": "offline reference suggestions; analyst review required",
        })

    omitted_guidance = max(0, len(triage["findings"]) - len(guidance))
    return {
        "report_type": "offline_investigation",
        "pipeline": [
            "caller_supplied_event_correlation",
            "caller_supplied_evidence_triage",
            "offline_defensive_playbook_lookup",
        ],
        "correlation": {
            "cluster_count": len(clusters),
            "clusters": clusters,
            "limitations": (
                "Correlation is deterministic and heuristic. Input events are not "
                "authenticated telemetry and clusters are not threat verdicts."
            ),
        },
        "triage": triage,
        "playbook_guidance": guidance,
        "playbook_guidance_omitted_count": omitted_guidance,
        "playbook_guidance_limit": MAX_GUIDANCE_FINDINGS,
        "scope_note": (
            "Offline composition only. No collection, network access, target scanning, "
            "payload execution, evidence authentication, or remediation occurred. "
            "Triage scores and caller verification flags are advisory. Playbook guidance "
            "is capped at 100 findings; remaining findings stay in triage without lookup."
        ),
    }
