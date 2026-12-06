"""Command-line interface for GODMAN's offline defensive playbook library.

Run from the repository root:
    python -m jarvis.playbook_cli search "SSRF redirect"
    python -m jarvis.playbook_cli list
    python -m jarvis.playbook_cli policy

This interface is data-only: it does not scan targets, execute payloads,
or make network requests.
"""
from __future__ import annotations

import argparse
import json
import sys

from .defensive_playbooks import corpus_policy, list_playbooks, search_playbooks


def _emit(payload: dict, *, stream=sys.stdout) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False), file=stream)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline GODMAN defensive security playbook reference."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    search_parser = subparsers.add_parser("search", help="Search defensive guidance.")
    search_parser.add_argument("query", help="Vulnerability or security topic.")
    search_parser.add_argument("--limit", type=int, default=5, help="Maximum results (1-20).")

    subparsers.add_parser("list", help="List all built-in playbooks.")
    subparsers.add_parser("policy", help="Show defensive corpus safety policy.")

    args = parser.parse_args()
    if args.command == "search":
        try:
            results = search_playbooks(args.query, limit=args.limit)
        except (TypeError, ValueError) as exc:
            _emit({"error": "invalid_search_input", "message": str(exc)}, stream=sys.stderr)
            return 2
        _emit({"query": args.query, "count": len(results), "results": results})
        return 0 if results else 1
    if args.command == "list":
        entries = list_playbooks()
        _emit({"count": len(entries), "playbooks": entries})
        return 0
    if args.command == "policy":
        _emit(corpus_policy())
        return 0
    parser.error("Unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
