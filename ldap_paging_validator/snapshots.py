"""Replica-local immutable result snapshot registry."""

from __future__ import annotations

import copy

from .bounded import BoundedLRUCache
from .models import ResourceLimits, Snapshot


class SnapshotRegistry:
    def __init__(self, limits: ResourceLimits | None = None) -> None:
        self.limits = limits or ResourceLimits()
        self._cache = BoundedLRUCache[
            tuple[str, str], Snapshot
        ](
            self.limits.snapshot_max_entries,
            self.limits.snapshot_max_bytes,
            name="stable-result-snapshots",
            weight_fn=lambda _key, snapshot: snapshot.memory_bytes or snapshot.memory_size(),
        )
        self.replications = 0

    def put(self, snapshot: Snapshot) -> None:
        self._cache.put((snapshot.replica_id, snapshot.snapshot_id), snapshot)

    def get(self, replica_id: str, snapshot_id: str) -> Snapshot | None:
        return self._cache.get((replica_id, snapshot_id))

    def require(self, replica_id: str, snapshot_id: str) -> Snapshot:
        snapshot = self.get(replica_id, snapshot_id)
        if snapshot is None:
            from .errors import SnapshotUnavailableError

            raise SnapshotUnavailableError(
                f"snapshot {snapshot_id} is not available on replica {replica_id}",
                reason="snapshot-not-replicated-or-evicted",
                replica_id=replica_id,
                snapshot_id=snapshot_id,
            )
        return snapshot

    def replicate(self, snapshot: Snapshot, target_replica_id: str) -> Snapshot:
        copied = copy.deepcopy(snapshot)
        copied.replica_id = target_replica_id
        self.put(copied)
        self.replications += 1
        return copied

    def stats(self):
        return self._cache.stats().__dict__
