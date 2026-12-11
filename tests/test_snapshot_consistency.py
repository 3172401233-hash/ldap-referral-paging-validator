import unittest
from dataclasses import replace

from ldap_paging_validator.factory import ALICE_PRINCIPAL, build_environment, user_query
from ldap_paging_validator.models import ResourceLimits, SortKey, order_entries


class SnapshotConsistencyTest(unittest.TestCase):
    def test_concurrent_sort_update_does_not_move_pinned_pages(self) -> None:
        env = build_environment(ResourceLimits(), entry_count=30, cookie_secret=b"snapshot")
        coord = env.coordinator
        query = user_query(page_size=10)
        conn = coord.auth.open_connection("replica-a")
        alice = coord.auth.simple_bind(conn, ALICE_PRINCIPAL)
        first = coord.start_search(alice, query)

        moved_dn = "cn=user-0000,ou=users,dc=example,dc=org"
        env.catalog_a.update_entry(moved_dn, attributes={"cn": ["zzz-moved-user"]})
        env.catalog_b.update_entry(moved_dn, attributes={"cn": ["zzz-moved-user"]})

        pages = coord.collect_pages(alice, first, query)
        collected = [entry.dn for page in pages for entry in page]
        expected = list(first.snapshot.ordered_dns)
        current_order = [entry.dn for entry in order_entries(env.catalog_a.query(query), query)]

        self.assertEqual(collected, expected)
        self.assertEqual(expected[0], moved_dn)
        self.assertNotEqual(current_order[0], moved_dn)
        self.assertEqual(len(set(collected)), 30)

    def test_reverse_sort_changes_snapshot_order(self) -> None:
        env = build_environment(ResourceLimits(), entry_count=12, cookie_secret=b"sort")
        coord = env.coordinator
        ascending = user_query(page_size=4)
        descending = replace(ascending, sort_keys=(SortKey("cn", reverse=True),))
        conn = coord.auth.open_connection("replica-a")
        alice = coord.auth.simple_bind(conn, ALICE_PRINCIPAL)

        asc = coord.start_search(alice, ascending)
        desc = coord.start_search(alice, descending)

        self.assertEqual(asc.snapshot.ordered_dns, tuple(reversed(desc.snapshot.ordered_dns)))
        self.assertNotEqual(asc.snapshot.digest, desc.snapshot.digest)

    def test_replicated_snapshot_keeps_digest(self) -> None:
        env = build_environment(ResourceLimits(), entry_count=10)
        snapshot = env.coordinator.snapshots.get("replica-a", "missing")
        query = user_query(page_size=5)
        entries = env.catalog_a.query(query)
        from ldap_paging_validator.models import Snapshot

        original = Snapshot.create(
            snapshot_id="snap-test",
            query=query,
            entries=entries,
            result_generation=env.catalog_a.generation,
            replica_id="replica-a",
            created_at=0.0,
        )
        copied = env.coordinator.snapshots.replicate(original, "replica-b")
        self.assertEqual(copied.digest, original.digest)
        self.assertEqual(copied.ordered_dns, original.ordered_dns)
        self.assertIsNone(snapshot)


if __name__ == "__main__":
    unittest.main()
