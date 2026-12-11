"""Bounded offline investigation orchestration for analyst-supplied data.

Composes event correlation, evidence triage, and defensive playbook retrieval.
It does not collect telemetry, authenticate evidence, scan targets, call external
services, or authorize remediation.
"""
from __future__ import annotations

from typing import Any, Iterable

from .defensive_playbooks import search_playbooks
from .evidence_triage import Evidence, build_report
from .security_event_correlation import correlate_events

MAX_FINDINGS = 10_000
MAX_PLAYBOOKS_PER_FINDING = 3
MAX_QUERY_LENGTH = 4096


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
    """
    clusters = correlate_events(events, window_seconds=window_seconds)
    triage = build_report(observations)
    if triage["input_count"] > MAX_FINDINGS:
        raise ValueError(f"observations exceeds safety limit ({MAX_FINDINGS})")

    guidance = []
    for finding in triage["findings"]:
        query = f"{finding['finding_type']} {finding['observation']}"
        query = query[:MAX_QUERY_LENGTH]
        matches = search_playbooks(query, limit=MAX_PLAYBOOKS_PER_FINDING)
        guidance.append({
            "finding_type": finding["finding_type"],
            "asset": finding["asset"],
            "playbooks": matches,
            "guidance_status": "offline reference suggestions; analyst review required",
        })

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
        "scope_note": (
            "Offline composition only. No collection, network access, target scanning, "
            "payload execution, evidence authentication, or remediation occurred. "
            "Triage scores and caller verification flags are advisory."
        ),
    }
