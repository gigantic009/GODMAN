# User Trust, Privacy & Data Lifecycle Checklist

This is a **product hardening checklist**, not a claim of legal compliance or completed implementation. GODMAN is currently a local Windows assistant; website-only items are marked conditional.

## Privacy and user control
- [ ] Publish a clear privacy notice explaining what conversation data, saved notes, tool audit records, configuration and diagnostics are stored, where, for how long, and why.
- [ ] Document terms of use, supported capabilities, limitations, and user responsibilities.
- [ ] Define a data-retention policy and provide a clear way to inspect, export and delete saved memory/history and audit records.
- [ ] Collect/process only data required for the feature; avoid unnecessary telemetry and redact secrets/PII from logs.
- [ ] Review third-party APIs, packages, voice components and SDKs for data handling, permissions, security posture and license obligations.
- [ ] Explain local vs cloud processing and obtain informed consent before optional voice, cloud or external integrations.
- [ ] If a public website, account system or subscription is introduced: add appropriate cookie notice/consent, terms, refund/cancellation policy, unsubscribe controls and age/guardian-consent handling as applicable.

## Honest and safe product communication
- [ ] Do not publish fabricated reviews, testimonials, benchmarks or security certifications.
- [ ] Do not make unsupported claims about accuracy, autonomy, privacy, security or threat detection.
- [ ] Disclose limitations, experimental features, cloud dependencies and meaningful costs before user commitment.
- [ ] Use only properly licensed images, icons, fonts and other assets; retain attribution/license records where required.

## Accessibility and usability (for any UI)
- [ ] Provide meaningful alt text for informative images; mark decorative images appropriately.
- [ ] Meet readable color contrast and do not convey status by color alone.
- [ ] Ensure all controls work with keyboard navigation, visible focus, and sensible focus order.
- [ ] Avoid deceptive consent, cancellation or permission flows.

## Verification
- [ ] Turn each applicable item into an implementation task and automated/manual test.
- [ ] Review this checklist whenever features, data flows, integrations or deployment change.
- [ ] Obtain jurisdiction- and product-specific legal review before claiming compliance.

**Status:** Planning checklist. Items are not verified as implemented.
