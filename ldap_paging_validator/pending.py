"""Bounded registry for in-flight LDAP responses with generation fencing."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .bounded import BoundedLRUCache, deep_size
from .errors import StaleResponseError
from .models import BindSession, Connection, ResourceLimits


@dataclass
class PendingResponse:
    request_id: str
    connection_id: str
    bind_session_id: str
    auth_epoch: int
    query_fingerprint: str
    snapshot_id: str | None
    payload: Any
    created_at: float
    deadline: float | None = None
    state: str = "pending"

    def memory_size(self) -> int:
        return deep_size(self)


class PendingRegistry:
    def __init__(
        self,
        limits: ResourceLimits | None = None,
        clock=time.monotonic,
    ) -> None:
        self.limits = limits or ResourceLimits()
        self.clock = clock
        self._cache = BoundedLRUCache(
            self.limits.pending_max_entries,
            self.limits.pending_max_bytes,
            name="pending-results",
            weight_fn=lambda _key, value: value.memory_size(),
        )
        self.delivered = 0
        self.rejected_stale = 0
        self.expired = 0

    def register(
        self,
        request_id: str,
        connection: Connection,
        session: BindSession,
        *,
        query_fingerprint: str,
        snapshot_id: str | None,
        payload: Any,
        ttl_seconds: float | None = 30.0,
    ) -> PendingResponse:
        now = self.clock()
        response = PendingResponse(
            request_id=request_id,
            connection_id=connection.connection_id,
            bind_session_id=session.bind_id,
            auth_epoch=session.auth_epoch,
            query_fingerprint=query_fingerprint,
            snapshot_id=snapshot_id,
            payload=payload,
            created_at=now,
            deadline=now + ttl_seconds if ttl_seconds is not None else None,
        )
        self._cache.put(request_id, response)
        return response

    def get(self, request_id: str) -> PendingResponse | None:
        return self._cache.get(request_id)

    def deliver(self, request_id: str, session: BindSession) -> Any:
        response = self._cache.get(request_id)
        if response is None:
            raise StaleResponseError(
                f"pending response {request_id} is unknown or evicted",
                details={"request_id": request_id},
            )
        now = self.clock()
        if response.deadline is not None and response.deadline <= now:
            response.state = "expired"
            self._cache.put(request_id, response)
            self.expired += 1
            raise StaleResponseError(
                f"pending response {request_id} expired before delivery",
                details={"request_id": request_id},
            )
        if (
            response.connection_id != session.connection_id
            or response.bind_session_id != session.bind_id
            or response.auth_epoch != session.auth_epoch
        ):
            response.state = "stale"
            self._cache.put(request_id, response)
            self.rejected_stale += 1
            raise StaleResponseError(
                "delayed response belongs to a previous connection/bind generation",
                details={
                    "request_id": request_id,
                    "old_connection": response.connection_id,
                    "current_connection": session.connection_id,
                    "old_bind": response.bind_session_id,
                    "current_bind": session.bind_id,
                    "old_auth_epoch": response.auth_epoch,
                    "current_auth_epoch": session.auth_epoch,
                },
            )
        response.state = "delivered"
        self._cache.put(request_id, response)
        self.delivered += 1
        return response.payload

    def reap_expired(self) -> int:
        now = self.clock()
        expired = []
        for request_id in self._cache.keys():
            response = self._cache.peek(request_id)
            if response is not None and response.deadline is not None and response.deadline <= now:
                expired.append(request_id)
        for request_id in expired:
            self._cache.pop(request_id)
            self.expired += 1
        return len(expired)

    def stats(self):
        stats = self._cache.stats()
        return {
            "cache": stats.__dict__,
            "delivered": self.delivered,
            "rejected_stale": self.rejected_stale,
            "expired": self.expired,
        }
