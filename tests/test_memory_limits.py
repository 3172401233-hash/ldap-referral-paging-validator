import unittest

from ldap_paging_validator.auth import AuthManager
from ldap_paging_validator.factory import ALICE_PRINCIPAL, build_environment, user_query
from ldap_paging_validator.models import BindSession, Connection, ResourceLimits, AuthStage
from ldap_paging_validator.pending import PendingRegistry
from ldap_paging_validator.scenario import _memory_within_limits, run_chaos_validation


class MemoryCeilingTest(unittest.TestCase):
    def test_coordinator_registries_respect_tiny_caps_under_churn(self) -> None:
        limits = ResourceLimits(
            cookie_max_entries=4,
            cookie_max_bytes=1024 * 1024,
            bind_max_entries=4,
            bind_max_bytes=1024 * 1024,
            connection_max_entries=4,
            connection_max_bytes=1024 * 1024,
            referral_max_entries=4,
            referral_max_bytes=1024 * 1024,
            pending_max_entries=4,
            pending_max_bytes=1024 * 1024,
            cache_max_entries=4,
            cache_max_bytes=1024 * 1024,
            snapshot_max_entries=4,
            snapshot_max_bytes=1024 * 1024,
        )
        env = build_environment(limits, entry_count=10, cookie_secret=b"memory")
        coord = env.coordinator
        conn = coord.auth.open_connection("replica-a")
        alice = coord.auth.simple_bind(conn, ALICE_PRINCIPAL)
        query = user_query(page_size=3)

        for _ in range(12):
            outcome = coord.start_search(alice, query)
            self.assertIsNotNone(outcome.result.cookie)

        ok, stats = _memory_within_limits(coord)
        self.assertTrue(ok, stats["violations"])
        self.assertLessEqual(len(coord.cookies._cache), limits.cookie_max_entries)
        self.assertLessEqual(len(coord.snapshots._cache), limits.snapshot_max_entries)
        self.assertLessEqual(env.catalog_a.cache.stats().entries, limits.cache_max_entries)

    def test_auth_registries_evict_under_connection_churn(self) -> None:
        limits = ResourceLimits(connection_max_entries=3, bind_max_entries=3)
        auth = AuthManager(limits)
        for _ in range(10):
            connection = auth.open_connection("replica-a")
            auth.simple_bind(connection, ALICE_PRINCIPAL)
        self.assertLessEqual(len(auth.connections), 3)
        self.assertLessEqual(len(auth.sessions), 3)
        self.assertTrue(auth.connections.stats().within_limits)
        self.assertTrue(auth.sessions.stats().within_limits)

    def test_pending_registry_has_hard_entry_cap(self) -> None:
        limits = ResourceLimits(pending_max_entries=3, pending_max_bytes=1024 * 1024)
        registry = PendingRegistry(limits)
        connection = Connection(
            connection_id="conn-test",
            replica_id="replica-a",
            endpoint="ldap://a.example:389",
            generation=1,
            created_at=0.0,
        )
        session = BindSession(
            bind_id="bind-test",
            connection_id=connection.connection_id,
            principal=ALICE_PRINCIPAL,
            mechanism="SIMPLE",
            auth_epoch=1,
            stage=AuthStage.BOUND,
            created_at=0.0,
            updated_at=0.0,
        )
        for index in range(8):
            registry.register(
                f"request-{index}",
                connection,
                session,
                query_fingerprint="fp",
                snapshot_id="snap",
                payload={"index": index},
                ttl_seconds=None,
            )
        self.assertLessEqual(len(registry._cache), 3)
        self.assertTrue(registry._cache.stats().within_limits)

    def test_referral_dedup_cache_is_bounded(self) -> None:
        env = build_environment(ResourceLimits(referral_max_entries=3), entry_count=4)
        resolver = env.coordinator.referrals
        for index in range(10):
            trace = resolver.follow(f"ldap://unknown-{index}.example:389/dc=unknown,dc=org")
            self.assertEqual(trace.status, "unknown_target")
        self.assertLessEqual(len(resolver.processed), 3)

    def test_end_to_end_scenario_reports_memory_within_default_limits(self) -> None:
        report = run_chaos_validation(entry_count=40)
        self.assertTrue(report.memory_ok)
        self.assertEqual([], report.memory_stats["violations"])


if __name__ == "__main__":
    unittest.main()
