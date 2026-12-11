"""Paging coordinator that fences cookies and orchestrates replica failover."""

from __future__ import annotations

import time
from dataclasses import dataclass
from itertools import count
from typing import Any

from .auth import AuthManager
from .catalog import Cluster, ReferralResolver
from .cursors import CookieStore, CursorRecord
from .errors import CursorBindingError, SnapshotUnavailableError
from .models import (
    AuthStage,
    BindSession,
    Connection,
    CursorContext,
    PageResult,
    QuerySpec,
    ResourceLimits,
    Snapshot,
)
from .pending import PendingRegistry
from .snapshots import SnapshotRegistry


@dataclass
class PageOutcome:
    result: PageResult
    session: BindSession
    connection: Connection
    snapshot: Snapshot
    request_id: str
    resumed: bool = False


@dataclass
class MigrationOutcome:
    old_record: CursorRecord
    new_record: CursorRecord
    token: str
    snapshot: Snapshot
    session: BindSession
    connection: Connection


class PagingCoordinator:
    def __init__(
        self,
        cluster: Cluster,
        limits: ResourceLimits | None = None,
        clock=time.monotonic,
        *,
        cookie_secret: bytes | None = None,
        cookie_ttl_seconds: float | None = 300.0,
    ) -> None:
        self.cluster = cluster
        self.limits = limits or ResourceLimits()
        self.clock = clock
        self.auth = AuthManager(self.limits, clock=clock)
        self.cookies = CookieStore(
            self.limits,
            clock=clock,
            secret=cookie_secret,
            ttl_seconds=cookie_ttl_seconds,
        )
        self.snapshots = SnapshotRegistry(self.limits)
        self.pending = PendingRegistry(self.limits, clock=clock)
        self.referrals = ReferralResolver(cluster, self.limits)
        self._request_ids = count(1)
        self._snapshot_ids = count(1)
        self.queries_started = 0
        self.pages_served = 0
        self.cursor_rejections = 0
        self.restarts_requested = 0
        self.migrations = 0

    def context_for(
        self,
        session: BindSession,
        query: QuerySpec,
        snapshot: Snapshot,
    ) -> CursorContext:
        return CursorContext(
            principal=session.principal,
            auth_stage=session.stage.value,
            bind_session_id=session.bind_id,
            connection_id=session.connection_id,
            auth_epoch=session.auth_epoch,
            query_fingerprint=query.fingerprint,
            snapshot_id=snapshot.snapshot_id,
            snapshot_digest=snapshot.digest,
            result_generation=snapshot.result_generation,
        )

    def _request_id(self) -> str:
        return f"req-{next(self._request_ids):08d}"

    def start_search(
        self,
        session: BindSession,
        query: QuerySpec,
        *,
        request_id: str | None = None,
    ) -> PageOutcome:
        connection = self.auth.get_connection(session.connection_id)
        current_session = self.auth.bound_session(connection)
        catalog = self.cluster.get(connection.replica_id)

        entries = catalog.query(query)
        snapshot_id = f"snap-{next(self._snapshot_ids):08d}"
        snapshot = Snapshot.create(
            snapshot_id=snapshot_id,
            query=query,
            entries=entries,
            result_generation=catalog.generation,
            replica_id=catalog.replica_id,
            created_at=self.clock(),
        )
        self.snapshots.put(snapshot)
        context = self.context_for(current_session, query, snapshot)
        result = self._build_page_result(
            snapshot=snapshot,
            offset=0,
            page_size=query.page_size,
            context=context,
            query_fingerprint=query.fingerprint,
        )
        self.queries_started += 1
        self.pages_served += 1
        return PageOutcome(
            result=result,
            session=current_session,
            connection=connection,
            snapshot=snapshot,
            request_id=request_id or self._request_id(),
        )

    def _build_page_result(
        self,
        *,
        snapshot: Snapshot,
        offset: int,
        page_size: int,
        context: CursorContext,
        query_fingerprint: str,
        lineage: tuple[str, ...] = (),
    ) -> PageResult:
        entries = snapshot.page(offset, page_size)
        next_offset = offset + len(entries)
        has_more = next_offset < snapshot.total
        cookie = None
        if has_more:
            _record, cookie = self.cookies.issue(
                context,
                next_offset,
                page_size,
                lineage=lineage,
            )
        return PageResult(
            entries=entries,
            cookie=cookie,
            offset=offset,
            page_size=page_size,
            snapshot_id=snapshot.snapshot_id,
            result_generation=snapshot.result_generation,
            has_more=has_more,
            query_fingerprint=query_fingerprint,
        )

    def next_page(
        self,
        session: BindSession,
        token: str,
        query: QuerySpec | None = None,
    ) -> PageOutcome:
        connection = self.auth.get_connection(session.connection_id)
        current_session = self.auth.bound_session(connection)
        try:
            record = self.cookies.resolve(token)
        except CursorBindingError:
            self.cursor_rejections += 1
            raise

        if query is not None and query.fingerprint != record.context.query_fingerprint:
            self.cursor_rejections += 1
            raise CursorBindingError(
                "cookie query parameters do not match the original query",
                reason="query-parameter-mismatch",
                expected=record.context.query_fingerprint,
                actual=query.fingerprint,
            )

        expected_context = CursorContext(
            principal=current_session.principal,
            auth_stage=current_session.stage.value,
            bind_session_id=current_session.bind_id,
            connection_id=connection.connection_id,
            auth_epoch=current_session.auth_epoch,
            query_fingerprint=record.context.query_fingerprint,
            snapshot_id=record.context.snapshot_id,
            snapshot_digest=record.context.snapshot_digest,
            result_generation=record.context.result_generation,
        )
        if record.context != expected_context:
            self.cursor_rejections += 1
            differences = self._context_differences(record.context, expected_context)
            raise CursorBindingError(
                "cookie is bound to a different user, connection, bind phase or generation",
                reason="session-context-mismatch",
                differences=differences,
            )

        snapshot = self.snapshots.get(connection.replica_id, record.context.snapshot_id)
        if snapshot is None:
            self.restarts_requested += 1
            raise SnapshotUnavailableError(
                "the pinned snapshot is not present on the current replica",
                reason="snapshot-missing",
                snapshot_id=snapshot.snapshot_id if snapshot else record.context.snapshot_id,
                replica_id=connection.replica_id,
            )
        if (
            snapshot.digest != record.context.snapshot_digest
            or snapshot.result_generation != record.context.result_generation
        ):
            self.restarts_requested += 1
            raise SnapshotUnavailableError(
                "snapshot lineage or digest differs from the cookie generation",
                reason="snapshot-generation-mismatch",
                snapshot_id=snapshot.snapshot_id,
            )

        result = self._build_page_result(
            snapshot=snapshot,
            offset=record.offset,
            page_size=record.page_size,
            context=record.context,
            query_fingerprint=record.context.query_fingerprint,
            lineage=record.lineage + (record.cursor_id,),
        )
        self.pages_served += 1
        return PageOutcome(
            result=result,
            session=current_session,
            connection=connection,
            snapshot=snapshot,
            request_id=self._request_id(),
        )

    def migrate_cookie(
        self,
        old_token: str,
        new_session: BindSession,
        query: QuerySpec | None = None,
    ) -> MigrationOutcome:
        old_record = self.cookies.resolve(old_token)
        connection = self.auth.get_connection(new_session.connection_id)
        current_session = self.auth.bound_session(connection)

        from .ldapdn import dn_equals

        if not dn_equals(current_session.principal, old_record.context.principal):
            self.cursor_rejections += 1
            raise CursorBindingError(
                "cannot migrate cursor to another bind identity",
                reason="principal-mismatch",
                old_principal=old_record.context.principal,
                new_principal=current_session.principal,
            )
        if current_session.stage.value != AuthStage.BOUND.value:
            raise CursorBindingError(
                "cursor migration requires a completed bind/SASL phase",
                reason="auth-phase-not-bound",
                auth_stage=current_session.stage.value,
            )
        if query is not None and query.fingerprint != old_record.context.query_fingerprint:
            raise CursorBindingError(
                "cannot migrate cursor with different query parameters",
                reason="query-parameter-mismatch",
            )

        snapshot = self.snapshots.get(connection.replica_id, old_record.context.snapshot_id)
        if snapshot is None:
            self.restarts_requested += 1
            raise SnapshotUnavailableError(
                "failover target does not have the same explainable snapshot",
                reason="snapshot-not-replicated",
                snapshot_id=old_record.context.snapshot_id,
                replica_id=connection.replica_id,
            )
        if snapshot.digest != old_record.context.snapshot_digest:
            self.restarts_requested += 1
            raise SnapshotUnavailableError(
                "replicated snapshot digest differs; refusing to splice result sets",
                reason="snapshot-digest-mismatch",
            )

        new_context = CursorContext(
            principal=current_session.principal,
            auth_stage=current_session.stage.value,
            bind_session_id=current_session.bind_id,
            connection_id=connection.connection_id,
            auth_epoch=current_session.auth_epoch,
            query_fingerprint=old_record.context.query_fingerprint,
            snapshot_id=old_record.context.snapshot_id,
            snapshot_digest=old_record.context.snapshot_digest,
            result_generation=old_record.context.result_generation,
        )
        new_record, token = self.cookies.issue(
            new_context,
            old_record.offset,
            old_record.page_size,
            lineage=old_record.lineage + (old_record.cursor_id,),
        )
        self.migrations += 1
        return MigrationOutcome(
            old_record=old_record,
            new_record=new_record,
            token=token,
            snapshot=snapshot,
            session=current_session,
            connection=connection,
        )

    def resume_next_page(
        self,
        old_token: str,
        new_session: BindSession,
        query: QuerySpec | None = None,
    ) -> tuple[MigrationOutcome, PageOutcome]:
        migration = self.migrate_cookie(old_token, new_session, query)
        page = self.next_page(migration.session, migration.token, query)
        page.resumed = True
        return migration, page

    def collect_pages(
        self,
        session: BindSession,
        first: PageOutcome,
        query: QuerySpec | None = None,
        *,
        max_pages: int = 10_000,
    ) -> list[list[Any]]:
        pages = [first.result.entries]
        current = first
        page_count = 1
        while current.result.cookie:
            if page_count >= max_pages:
                raise RuntimeError("page collection exceeded max_pages")
            current = self.next_page(session, current.result.cookie, query)
            pages.append(current.result.entries)
            page_count += 1
        return pages

    @staticmethod
    def completeness_report(pages: list[list[EntryLike]]) -> dict[str, Any]:
        dns = [entry.dn for page in pages for entry in page]
        unique = set(dns)
        duplicates = sorted({dn for dn in dns if dns.count(dn) > 1})
        return {
            "page_count": len(pages),
            "returned": len(dns),
            "unique": len(unique),
            "duplicates": duplicates,
            "missing_count": 0,
        }

    def stats(self) -> dict[str, Any]:
        return {
            "queries_started": self.queries_started,
            "pages_served": self.pages_served,
            "cursor_rejections": self.cursor_rejections,
            "restarts_requested": self.restarts_requested,
            "migrations": self.migrations,
            "auth": self.auth.stats(),
            "cookies": self.cookies.stats(),
            "snapshots": self.snapshots.stats(),
            "pending": self.pending.stats(),
            "referrals": self.referrals.stats(),
        }

    @staticmethod
    def _context_differences(expected: CursorContext, actual: CursorContext) -> dict[str, Any]:
        fields = (
            "principal",
            "auth_stage",
            "bind_session_id",
            "connection_id",
            "auth_epoch",
            "query_fingerprint",
            "snapshot_id",
            "snapshot_digest",
            "result_generation",
        )
        return {
            name: {"cookie": getattr(expected, name), "presented": getattr(actual, name)}
            for name in fields
            if getattr(expected, name) != getattr(actual, name)
        }


class EntryLike:
    dn: str
