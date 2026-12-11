"""Bounded LRU containers and conservative object-memory accounting."""

from __future__ import annotations

import dataclasses
import sys
import threading
from collections import OrderedDict
from collections.abc import Callable, Hashable, Iterator
from dataclasses import dataclass
from typing import Generic, TypeVar

from .errors import CapacityExceeded

K = TypeVar("K", bound=Hashable)
V = TypeVar("V")


def deep_size(value: object, seen: set[int] | None = None) -> int:
    """Return a conservative recursive byte estimate for plain Python data."""

    if seen is None:
        seen = set()
    value_id = id(value)
    if value_id in seen:
        return 0
    seen.add(value_id)

    size = sys.getsizeof(value)
    if isinstance(value, dict):
        for key, item in value.items():
            size += deep_size(key, seen) + deep_size(item, seen)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            size += deep_size(item, seen)
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            try:
                item = getattr(value, field.name)
            except Exception:
                continue
            size += deep_size(item, seen)
    elif hasattr(value, "__dict__"):
        for item in vars(value).values():
            size += deep_size(item, seen)
    return size


@dataclass(frozen=True)
class CacheStats:
    name: str
    entries: int
    max_entries: int
    bytes_used: int
    max_bytes: int | None
    evictions: int

    @property
    def within_limits(self) -> bool:
        if self.entries > self.max_entries:
            return False
        return self.max_bytes is None or self.bytes_used <= self.max_bytes


class BoundedLRUCache(Generic[K, V]):
    """LRU cache with simultaneous entry-count and byte ceilings."""

    def __init__(
        self,
        max_entries: int,
        max_bytes: int | None = None,
        *,
        name: str = "cache",
        weight_fn: Callable[[K, V], int] | None = None,
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive or None")
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.name = name
        self._weight_fn = weight_fn
        self._data: OrderedDict[K, V] = OrderedDict()
        self._weights: dict[K, int] = {}
        self._bytes_used = 0
        self.evictions = 0
        self._lock = threading.RLock()

    def _weight(self, key: K, value: V) -> int:
        if self._weight_fn is not None:
            return int(self._weight_fn(key, value))
        return deep_size(key) + deep_size(value)

    def get(self, key: K) -> V | None:
        with self._lock:
            if key not in self._data:
                return None
            self._data.move_to_end(key)
            return self._data[key]

    def peek(self, key: K) -> V | None:
        with self._lock:
            return self._data.get(key)

    def put(self, key: K, value: V) -> list[K]:
        """Insert or replace and evict LRU entries until both ceilings hold."""

        item_weight = self._weight(key, value)
        if self.max_bytes is not None and item_weight > self.max_bytes:
            raise CapacityExceeded(
                f"{self.name}: single item needs {item_weight} bytes, "
                f"limit is {self.max_bytes}",
                details={"name": self.name, "weight": item_weight, "limit": self.max_bytes},
            )

        evicted: list[K] = []
        with self._lock:
            if key in self._data:
                self._bytes_used -= self._weights.pop(key, 0)
            self._data[key] = value
            self._weights[key] = item_weight
            self._bytes_used += item_weight
            self._data.move_to_end(key)

            while len(self._data) > self.max_entries or (
                self.max_bytes is not None and self._bytes_used > self.max_bytes
            ):
                if len(self._data) <= 1:
                    break
                evicted_key, _ = self._data.popitem(last=False)
                self._bytes_used -= self._weights.pop(evicted_key, 0)
                self.evictions += 1
                evicted.append(evicted_key)
        return evicted

    def pop(self, key: K) -> V | None:
        with self._lock:
            value = self._data.pop(key, None)
            if value is not None:
                self._bytes_used -= self._weights.pop(key, 0)
            return value

    def invalidate_if(self, predicate: Callable[[K, V], bool]) -> int:
        with self._lock:
            doomed = [key for key, value in self._data.items() if predicate(key, value)]
            for key in doomed:
                self.pop(key)
            return len(doomed)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._weights.clear()
            self._bytes_used = 0

    def stats(self) -> CacheStats:
        with self._lock:
            return CacheStats(
                name=self.name,
                entries=len(self._data),
                max_entries=self.max_entries,
                bytes_used=self._bytes_used,
                max_bytes=self.max_bytes,
                evictions=self.evictions,
            )

    @property
    def bytes_used(self) -> int:
        with self._lock:
            return self._bytes_used

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._data

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def __iter__(self) -> Iterator[K]:
        with self._lock:
            return iter(list(self._data))

    def keys(self) -> list[K]:
        with self._lock:
            return list(self._data.keys())

    def values(self) -> list[V]:
        with self._lock:
            return list(self._data.values())
