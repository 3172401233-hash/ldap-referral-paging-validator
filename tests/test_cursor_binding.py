import unittest
from dataclasses import replace

from ldap_paging_validator.errors import (
    CursorBindingError,
    CursorExpiredError,
    CursorUnknownError,
    SnapshotUnavailableError,
)
from ldap_paging_validator.factory import (
    ALICE_PRINCIPAL,
    BOB_PRINCIPAL,
    ManualClock,
    build_environment,
    user_query,
)
from ldap_paging_validator.models import ResourceLimits, SortKey


class CursorBindingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.env = build_environment(ResourceLimits(), entry_count=40, cookie_secret=b"test-secret")
        self.coord = self.env.coordinator
        self.query = user_query(page_size=8)
        self.conn = self.coord.auth.open_connection("replica-a")
        self.alice = self.coord.auth.simple_bind(self.conn, ALICE_PRINCIPAL)

    def collect(self, session, first):
        return self.coord.collect_pages(session, first, self.query)

    def test_full_cookie_chain_returns_each_snapshot_entry_once(self) -> None:
        first = self.coord.start_search(self.alice, self.query)
        pages = self.collect(self.alice, first)
        dns = [entry.dn for page in pages for entry in page]

        self.assertEqual(dns, list(first.snapshot.ordered_dns))
        self.assertEqual(len(dns), 40)
        self.assertEqual(len(set(dns)), 40)

    def test_cookie_from_alice_is_rejected_for_bob(self) -> None:
        first = self.coord.start_search(self.alice, self.query)
        bob_conn = self.coord.auth.open_connection("replica-a")
        bob = self.coord.auth.simple_bind(bob_conn, BOB_PRINCIPAL)

        with self.assertRaises(CursorBindingError) as context:
            self.coord.next_page(bob, first.result.cookie, self.query)
        self.assertEqual(context.exception.reason, "session-context-mismatch")
        self.assertIn("principal", context.exception.details["differences"])

    def test_cookie_rejects_changed_query_parameters(self) -> None:
        first = self.coord.start_search(self.alice, self.query)
        changed_page_size = replace(self.query, page_size=4)
        with self.assertRaises(CursorBindingError) as page_context:
            self.coord.next_page(self.alice, first.result.cookie, changed_page_size)
        self.assertEqual(page_context.exception.reason, "query-parameter-mismatch")

        changed_sort = replace(self.query, sort_keys=(SortKey("uid", reverse=True),))
        with self.assertRaises(CursorBindingError):
            self.coord.next_page(self.alice, first.result.cookie, changed_sort)

    def test_unknown_or_random_cookie_is_rejected(self) -> None:
        with self.assertRaises(CursorUnknownError):
            self.coord.next_page(self.alice, "pc-not-a-real-cookie", self.query)

    def test_expired_cookie_is_rejected(self) -> None:
        clock = ManualClock()
        env = build_environment(ResourceLimits(), entry_count=20, clock=clock, cookie_secret=b"expiry")
        coord = env.coordinator
        conn = coord.auth.open_connection("replica-a")
        alice = coord.auth.simple_bind(conn, ALICE_PRINCIPAL)
        query = user_query(page_size=5)
        first = coord.start_search(alice, query)
        self.assertIsNotNone(first.result.cookie)

        clock.advance(301)
        with self.assertRaises(CursorExpiredError):
            coord.next_page(alice, first.result.cookie, query)

    def test_failover_requires_explicit_migration_or_restart(self) -> None:
        env = build_environment(ResourceLimits(), entry_count=80, cookie_secret=b"failover")
        coord = env.coordinator
        query = user_query(page_size=16)
        conn_a = coord.auth.open_connection("replica-a")
        alice_a = coord.auth.simple_bind(conn_a, ALICE_PRINCIPAL)
        first = coord.start_search(alice_a, query)
        second = coord.next_page(alice_a, first.result.cookie, query)
        old_cookie = second.result.cookie
        self.assertIsNotNone(old_cookie)

        env.cluster.failover("replica-b", term=2)
        coord.auth.close_connection(conn_a.connection_id)
        conn_b = coord.auth.open_connection("replica-b")
        alice_b = coord.auth.simple_bind(conn_b, ALICE_PRINCIPAL)

        with self.assertRaises(CursorBindingError):
            coord.next_page(alice_b, old_cookie, query)
        with self.assertRaises(SnapshotUnavailableError) as missing:
            coord.migrate_cookie(old_cookie, alice_b, query)
        self.assertEqual(missing.exception.reason, "snapshot-not-replicated")

        coord.snapshots.replicate(first.snapshot, "replica-b")
        migration, resumed = coord.resume_next_page(old_cookie, alice_b, query)
        self.assertTrue(resumed.resumed)
        self.assertEqual(resumed.result.offset, 32)
        self.assertEqual(resumed.snapshot.digest, first.snapshot.digest)
        self.assertEqual(migration.new_record.context.connection_id, conn_b.connection_id)

        suffix = coord.collect_pages(alice_b, resumed, query)
        prefix = [first.result.entries, second.result.entries]
        dns = [entry.dn for page in prefix + suffix for entry in page]
        self.assertEqual(dns, list(first.snapshot.ordered_dns))
        self.assertEqual(len(dns), 80)
        self.assertEqual(len(set(dns)), 80)


if __name__ == "__main__":
    unittest.main()
