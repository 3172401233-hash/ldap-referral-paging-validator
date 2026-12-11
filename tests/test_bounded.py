import unittest

from ldap_paging_validator.bounded import BoundedLRUCache, CapacityExceeded, deep_size
from ldap_paging_validator.models import ResourceLimits


class BoundedContainerTest(unittest.TestCase):
    def test_lru_entry_capacity_evicts_oldest(self) -> None:
        cache = BoundedLRUCache[str, int](3)
        cache.put("a", 1)
        cache.put("b", 2)
        cache.put("c", 3)
        cache.get("a")
        cache.put("d", 4)

        self.assertEqual(len(cache), 3)
        self.assertNotIn("b", cache)
        self.assertIn("a", cache)
        self.assertIn("d", cache)
        self.assertGreater(cache.evictions, 0)
        self.assertTrue(cache.stats().within_limits)

    def test_byte_capacity_evicts_until_limit_holds(self) -> None:
        cache = BoundedLRUCache[str, int](100, max_bytes=100, weight_fn=lambda _k, value: value)
        cache.put("a", 60)
        cache.put("b", 50)

        self.assertNotIn("a", cache)
        self.assertIn("b", cache)
        stats = cache.stats()
        self.assertLessEqual(stats.bytes_used, stats.max_bytes)

    def test_single_oversized_item_is_rejected(self) -> None:
        cache = BoundedLRUCache[str, int](2, max_bytes=10, weight_fn=lambda _k, value: value)
        with self.assertRaises(CapacityExceeded):
            cache.put("large", 20)
        self.assertEqual(len(cache), 0)

    def test_deep_size_covers_nested_containers(self) -> None:
        value = {"dn": "cn=one", "values": ["a", "bb"], "nested": {"x": [1, 2]}}
        self.assertGreater(deep_size(value), 100)

    def test_resource_limits_reject_non_positive(self) -> None:
        with self.assertRaises(ValueError):
            ResourceLimits(cookie_max_entries=0).validate()


if __name__ == "__main__":
    unittest.main()
