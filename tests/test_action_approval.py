"""Regression tests for exact-action single-use approval grants."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from jarvis.action_approval import ApprovalDenied, OneTimeActionApprovals


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.now = [100.0]
        self.seen = []
        self.approvals = OneTimeActionApprovals(
            lambda action: self.seen.append(action) or True,
            ttl_seconds=10, clock=lambda: self.now[0])
        self.action = dict(actor="owner", tool="firewall.apply", target="local-host",
                           arguments={"rule": "block", "port": 443},
                           risk="system", policy_version="v1")

    def request(self):
        return self.approvals.request(**self.action)

    def test_exact_action_consumes_once(self):
        grant = self.request()
        self.approvals.consume(grant.token, **self.action)
        with self.assertRaises(ApprovalDenied):
            self.approvals.consume(grant.token, **self.action)

    def test_argument_change_rejected_and_token_burned(self):
        grant = self.request()
        changed = dict(self.action)
        changed["arguments"] = {"rule": "allow", "port": 443}
        with self.assertRaises(ApprovalDenied):
            self.approvals.consume(grant.token, **changed)
        with self.assertRaises(ApprovalDenied):
            self.approvals.consume(grant.token, **self.action)

    def test_tool_target_actor_risk_policy_each_bound(self):
        for field, value in (("tool", "other"), ("target", "remote"),
                             ("actor", "other"), ("risk", "read"),
                             ("policy_version", "v2")):
            grant = self.request()
            changed = dict(self.action)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ApprovalDenied):
                self.approvals.consume(grant.token, **changed)

    def test_expiry(self):
        grant = self.request()
        self.now[0] = grant.expires_at
        with self.assertRaises(ApprovalDenied):
            self.approvals.consume(grant.token, **self.action)

    def test_decline_issues_no_grant(self):
        denied = OneTimeActionApprovals(lambda _: False, clock=lambda: self.now[0])
        with self.assertRaises(ApprovalDenied):
            denied.request(**self.action)

    def test_confirmation_receives_detached_action(self):
        grant = self.request()
        self.seen[0]["arguments"]["port"] = 1
        self.approvals.consume(grant.token, **self.action)

    def test_bad_arguments_rejected_before_confirmation(self):
        bad = dict(self.action)
        bad["arguments"] = {"x": float("nan")}
        with self.assertRaises(ValueError):
            self.approvals.request(**bad)
        self.assertEqual(self.seen, [])

    def test_ttl_bounds(self):
        for ttl in (0, 301, float("inf")):
            with self.assertRaises(ValueError):
                OneTimeActionApprovals(lambda _: True, ttl_seconds=ttl)

    def test_pending_grant_capacity(self):
        bounded = OneTimeActionApprovals(lambda _: True, max_pending_grants=1,
                                         clock=lambda: self.now[0])
        bounded.request(**self.action)
        with self.assertRaises(ApprovalDenied):
            bounded.request(**self.action)

    def test_expired_grants_reclaimed_for_capacity(self):
        bounded = OneTimeActionApprovals(lambda _: True, ttl_seconds=1,
                                         max_pending_grants=1, clock=lambda: self.now[0])
        bounded.request(**self.action)
        self.now[0] += 2
        bounded.request(**self.action)

    def test_invalid_token_type_denied(self):
        grant = self.request()
        with self.assertRaises(ApprovalDenied):
            self.approvals.consume([], **self.action)
        self.approvals.consume(grant.token, **self.action)

    def test_pending_grant_limit_validation(self):
        for limit in (0, 100001, True, 1.5):
            with self.assertRaises(ValueError):
                OneTimeActionApprovals(lambda _: True, max_pending_grants=limit)


if __name__ == "__main__":
    unittest.main()
