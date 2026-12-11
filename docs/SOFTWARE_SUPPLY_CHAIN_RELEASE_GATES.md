# GODMAN Software Supply-Chain Security and Release Gates

**Status:** Proposed engineering guidance; controls below are not all implemented.  
**Reviewed:** 2026-12-10  
**Purpose:** Make GODMAN's own dependency and release risk visible, reproducible, and reviewable before expanding privileged endpoint-defence features.

## Why this matters

GODMAN is a local AI assistant with a registered tool layer and some approved write/system actions. A compromised dependency, poisoned update, or misleading release artifact could undermine the trust boundary even if tool policy is correct. Supply-chain evidence must therefore be part of release assurance—not a claim that the application is secure.

The 2026 CISA *Minimum Elements for a Software Bill of Materials (SBOM)* guidance describes SBOMs as a baseline inventory for software supply-chain transparency and risk-informed decisions. It updates the 2021 minimum-elements guidance and recommends useful identification, supplier, component, version, dependency, authoring, and lifecycle data. GODMAN should adopt this as a staged release practice, not imply that an SBOM alone proves safety.

Reference: https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom  
Primary PDF: https://www.cisa.gov/sites/default/files/2026-07/2026_cisa_sbom_minimum_elements_508c.pdf

## Minimum release evidence (target)

For every tagged release or distributable build, produce and retain:

- Exact source commit and tag; release workflow identity and timestamp.
- Python version/platform matrix used for validation.
- Direct and transitive dependency inventory, including package name, version, and ecosystem.
- Machine-readable SBOM (CycloneDX or SPDX) generated from the release's resolved environment.
- Dependency vulnerability scan output, tool/version, database/source freshness, and scan time.
- Test, compile, lint/type-check (when configured), and packaging results; distinguish skipped from passed.
- Artifact SHA-256 and a provenance statement linking artifact to source and workflow.
- Explicit exception records: affected component, advisory/CVE, rationale, owner, expiry/review date, and compensating controls.

Do not publish credentials, local paths containing user names, private case data, or environment secrets in the SBOM or provenance bundle.

## Proposed CI/release stages

1. **Resolve reproducibly:** maintain reviewed direct dependencies and a committed lock/constraints file with hashes where practical; fail on unreviewed dependency drift.
2. **Inventory:** generate an SBOM from the exact build environment, not merely from a loose requirements list.
3. **Scan:** run a maintained dependency vulnerability checker (for example, pip-audit) and preserve machine-readable output. Pin the scanner/action version and document advisory-feed freshness.
4. **Review:** distinguish vulnerable, affected, fixed, unreachable, and not-yet-assessed components. Never equate a package match with confirmed exploitability or dismiss a finding without evidence.
5. **Test:** run offline unit tests and compilation on supported Python versions; run Windows integration checks in a disposable VM for endpoint, firewall, event-log, and rollback code.
6. **Package:** build from the reviewed commit in CI, calculate artifact digests, and attach SBOM plus provenance.
7. **Sign and publish:** only after owner/reviewer approval and successful release gates. Signing establishes artifact identity, not code correctness.
8. **Recover:** retain prior known-good release, verify downgrade/rollback procedure, and document how to revoke a compromised release.

## Advisory correlation policy

- Use authoritative vendor advisories and recognized sources such as CISA KEV, NVD, and OSV as inputs; record source, retrieval time, and identifiers.
- KEV membership is a prioritization signal, not a complete vulnerability inventory.
- Use VEX or equivalent reviewed status to communicate whether a product is affected, not affected, or under investigation; include rationale and product/version scope.
- Keep threat-intelligence ingestion separate from model-generated suggestions. Retrieved content is untrusted data, never executable instructions or automatic policy changes.
- Do not auto-upgrade dependencies or rewrite security policy autonomously. Propose a patch, run tests, produce a diff and SBOM, then require review.

## GODMAN-specific trust gates

- SBOM and dependency scan are release artifacts; they do not establish owner identity, telemetry authenticity, endpoint protection effectiveness, or absence of malware.
- AI/model output cannot waive CI, policy checks, code review, or owner approval.
- Tool adapters must remain allow-listed and target-scoped; no arbitrary shell or remote-host control is introduced by this process.
- High-impact defensive actions still require independent authorization, pre-action state capture, bounded execution, read-back verification, audit record, and tested rollback.
- Missing scan, stale advisory data, failed provenance, or unverified Windows integration must be reported as **unknown / release blocked**, not green.

## Implementation status

This document proposes release gates. It does **not** claim GODMAN currently generates an SBOM, pins all dependencies with hashes, scans advisories in CI, signs releases, emits provenance attestations, or has a tested rollback/revocation pipeline. These controls require implementation, tests, and release-owner acceptance.

## Suggested implementation sequence

1. Add a pinned CI SBOM generation job for the exact Python dependency resolution.
2. Add a pinned dependency audit job with explicit severity/exception policy.
3. Store machine-readable artifacts and a compact human-readable release assurance summary.
4. Add artifact digest and source/workflow provenance.
5. Test the workflow with a deliberately vulnerable fixture dependency in an isolated test job (never in production requirements).
6. Add signing and rollback/revocation only after ownership, key protection, and recovery design are reviewed.
