import unittest

from ldap_paging_validator.catalog import ReferralResolver
from ldap_paging_validator.errors import ReferralLoopError, RevokedTargetError
from ldap_paging_validator.factory import PARTNERS_BASE, build_environment
from ldap_paging_validator.models import ResourceLimits


class ReferralSafetyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.env = build_environment(ResourceLimits(), entry_count=12)
        self.resolver = self.env.coordinator.referrals

    def test_a_b_cycle_is_detected_and_reported(self) -> None:
        url = "ldap://b.example:389/dc=example,dc=org"
        trace = self.resolver.follow(url, max_hops=4)
        self.assertEqual(trace.status, "loop_detected")
        self.assertGreaterEqual(len(trace.cycle), 3)
        self.assertIn("ldap://b.example:389/dc=example,dc=org", trace.cycle)
        self.assertGreaterEqual(self.resolver.loop_detections, 1)

        with self.assertRaises(ReferralLoopError):
            self.resolver.follow_strict(url)

    def test_repeated_referral_chain_is_deduplicated(self) -> None:
        url = "ldap://b.example:389/dc=example,dc=org"
        first = self.resolver.follow(url)
        second = self.resolver.follow(url)
        self.assertEqual(first.status, "loop_detected")
        self.assertTrue(second.deduplicated)
        self.assertEqual(second.status, "loop_detected")
        self.assertGreaterEqual(self.resolver.deduplicated, 1)

    def test_revoked_alias_target_is_blocked(self) -> None:
        url = "ldap://a.example:389/cn=old-alias,ou=aliases,dc=example,dc=org"
        trace = self.resolver.follow(url)
        self.assertEqual(trace.status, "revoked_target")
        self.assertTrue(any(hop.decision == "revoked" for hop in trace.hops))
        with self.assertRaises(RevokedTargetError):
            self.resolver.follow_strict(url)
        self.assertGreaterEqual(self.resolver.revoked_blocks, 1)

    def test_valid_referral_reaches_terminal_replica(self) -> None:
        trace = self.resolver.follow(f"ldap://a.example:389/{PARTNERS_BASE}")
        self.assertTrue(trace.ok, trace.status)
        self.assertEqual(trace.terminal_replica_id, "replica-b")
        self.assertEqual(trace.terminal_dn, PARTNERS_BASE)

    def test_unknown_endpoint_is_terminal_failure(self) -> None:
        trace = self.resolver.follow("ldap://unknown.example:389/dc=unknown,dc=org")
        self.assertEqual(trace.status, "unknown_target")

    def test_url_normalization(self) -> None:
        normalized = ReferralResolver.normalize_url("LDAP://A.Example:389/dc=Example,dc=org")
        self.assertTrue(normalized.startswith("ldap://a.example:389/dc="))
        self.assertIn("dc=org", normalized)


if __name__ == "__main__":
    unittest.main()
