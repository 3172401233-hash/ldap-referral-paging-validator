"""Opaque page cookies bound to a complete server-side request context."""

from __future__ import annotations

import os
import secrets
import time
from dataclasses import dataclass
from itertools import count

from .bounded import BoundedLRUCache, deep_size
from .errors import CursorExpiredError, CursorUnknownError
from .models import CursorContext, ResourceLimits


_UNSET = object()


@dataclass
class CursorRecord:
    cursor_id: str
    token: str
    context: CursorContext
    offset: int
    page_size: int
    issued_at: float
    expires_at: float | None = None
    lineage: tuple[str, ...] = ()
    memory_bytes: int = 0

    def memory_size(self) -> int:
        return deep_size(self)


class CookieStore:
    def __init__(
        self,
        limits: ResourceLimits | None = None,
        clock=time.monotonic,
        *,
        secret: bytes | None = None,
        ttl_seconds: float | None = 300.0,
    ) -> None:
        self.limits = limits or ResourceLimits()
        self.clock = clock
        self.secret = secret or os.urandom(32)
        self.ttl_seconds = ttl_seconds
        self._cache = BoundedLRUCache(
            self.limits.cookie_max_entries,
            self.limits.cookie_max_bytes,
            name="page-cookies",
            weight_fn=lambda _key, record: record.memory_bytes or record.memory_size(),
        )
        self._ids = count(1)
        self.issued = 0
        self.rejected_bindings = 0

    def issue(
        self,
        context: CursorContext,
        offset: int,
        page_size: int,
        *,
        ttl_seconds: float | None | object = _UNSET,
        lineage: tuple[str, ...] = (),
    ) -> tuple[CursorRecord, str]:
        now = self.clock()
        effective_ttl = self.ttl_seconds if ttl_seconds is _UNSET else ttl_seconds
        expires_at = now + effective_ttl if effective_ttl is not None else None
        cursor_id = f"cookie-{next(self._ids):08d}"
        token = f"pc_{secrets.token_urlsafe(24)}"
        record = CursorRecord(
            cursor_id=cursor_id,
            token=token,
            context=context,
            offset=offset,
            page_size=page_size,
            issued_at=now,
            expires_at=expires_at,
            lineage=lineage,
            memory_bytes=1024 + len(cursor_id) + len(token) + len(context.connection_id) + len(context.principal),
        )
        self._cache.put(token, record)
        self.issued += 1
        return record, record.token

    def resolve(self, token: str) -> CursorRecord:
        if not isinstance(token, str) or not token:
            raise CursorUnknownError("page cookie is empty or malformed")
        record = self._cache.get(token)
        if record is None:
            raise CursorUnknownError(
                "page cookie is unknown, evicted, or belongs to an old server generation",
                details={"token_prefix": token[:8]},
            )
        if record.expires_at is not None and self.clock() > record.expires_at:
            raise CursorExpiredError("page cookie has expired")
        return record

    def get(self, cursor_id: str) -> CursorRecord | None:
        for record in self._cache.values():
            if record.cursor_id == cursor_id:
                return record
        return None

    def reap_expired(self) -> int:
        now = self.clock()
        doomed = [
            cursor_id
            for cursor_id in self._cache.keys()
            if (record := self._cache.peek(cursor_id)) is not None
            and record.expires_at is not None
            and record.expires_at <= now
        ]
        for cursor_id in doomed:
            self._cache.pop(cursor_id)
        return len(doomed)

    def stats(self):
        stats = self._cache.stats()
        return {
            "cache": stats.__dict__,
            "issued": self.issued,
            "rejected_bindings": self.rejected_bindings,
        }
