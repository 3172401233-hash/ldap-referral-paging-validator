"""Scripted multi-fault scenario matching the task's failure interleaving."""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from .errors import CursorBindingError, StaleResponseError
from .factory import (
    ALICE_PRINCIPAL,
    BOB_PRINCIPAL,
    OTHER_BASE,
    PARTNERS_BASE,
    build_environment,
    user_query,
)
from .models import QuerySpec, ResourceLimits, SortKey, order_entries


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str = ""
    value: Any = None


@dataclass
class ChaosReport:
    checks: list[CheckResult] = field(default_factory=list)
    recovery_seconds: float = 0.0
    memory_ok: bool = True
    memory_stats: dict[str, Any] = field(default_factory=dict)
    entry_count: int = 80

    @property
    def ok(self) -> bool:
        return self.memory_ok and self.recovery_seconds <= 3.0 and all(check.passed for check in self.checks)

    def add(self, name: str, passed: bool, detail: str = "", value: Any = None) -> CheckResult:
        result = CheckResult(name=name, passed=passed, detail=detail, value=value)
        self.checks.append(result)
        return result

    def failures(self) -> list[CheckResult]:
        return [check for check in self.checks if not check.passed]


def _expect_error(
    report: ChaosReport,
    name: str,
    operation: Callable[[], Any],
    expected_type: type[BaseException],
    *,
    detail_contains: str | None = None,
) -> None:
    try:
        operation()
    except expected_type as exc:
        message = str(exc)
        passed = detail_contains is None or detail_contains in message
        report.add(name, passed, message[:500])
    except Exception as exc:  # pragma: no cover - diagnostic branch
        report.add(name, False, f"expected {expected_type.__name__}, got {type(exc).__name__}: {exc}")
    else:
        report.add(name, False, f"expected {expected_type.__name__} but operation succeeded")


def _iter_cache_stats(value: Any, path: str = "") -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(value, dict):
        if {"entries", "max_entries", "bytes_used", "max_bytes"}.issubset(value.keys()):
            found.append(value)
        for key, child in value.items():
            found.extend(_iter_cache_stats(child, f"{path}.{key}"))
    return found


def _memory_within_limits(coordinator) -> tuple[bool, dict[str, Any]]:
    stats = coordinator.stats()
    caches = _iter_cache_stats(stats)
    violations = []
    for cache in caches:
        if cache["entries"] > cache["max_entries"]:
            violations.append({"reason": "entries", **cache})
        if cache["max_bytes"] is not None and cache["bytes_used"] > cache["max_bytes"]:
            violations.append({"reason": "bytes", **cache})
    return not violations, {"cache_count": len(caches), "violations": violations, "stats": stats}


def run_chaos_validation(
    limits: ResourceLimits | None = None,
    *,
    entry_count: int = 80,
    clock: Callable[[], float] | None = None,
) -> ChaosReport:
    env = build_environment(limits, entry_count=entry_count, clock=clock)
    coord = env.coordinator
    report = ChaosReport(entry_count=entry_count)
    query = user_query(page_size=16)
    alice_dn = ALICE_PRINCIPAL
    bob_dn = BOB_PRINCIPAL

    conn_a = coord.auth.open_connection("replica-a")
    alice_a = coord.auth.simple_bind(conn_a, alice_dn)
    first = coord.start_search(alice_a, query)
    report.add(
        "initial_page_shape",
        len(first.result.entries) == query.page_size and bool(first.result.cookie),
        f"entries={len(first.result.entries)} cookie={bool(first.result.cookie)}",
        {"offset": first.result.offset, "snapshot": first.snapshot.snapshot_id},
    )

    page2 = coord.next_page(alice_a, first.result.cookie, query)
    report.add(
        "second_page_advances_offset",
        page2.result.offset == query.page_size and len(page2.result.entries) == query.page_size,
        f"offset={page2.result.offset}",
    )
    alice_continue_cookie = page2.result.cookie

    conn_bob_a = coord.auth.open_connection("replica-a")
    bob_a = coord.auth.simple_bind(conn_bob_a, bob_dn)
    bob_first = coord.start_search(bob_a, query)

    _expect_error(
        report,
        "cross_user_cookie_rejected",
        lambda: coord.next_page(bob_a, alice_continue_cookie, query),
        CursorBindingError,
        detail_contains="different user",
    )

    changed_query = replace(query, page_size=8)
    _expect_error(
        report,
        "changed_query_parameters_rejected",
        lambda: coord.next_page(bob_a, bob_first.result.cookie, changed_query),
        CursorBindingError,
        detail_contains="query parameters",
    )

    late_payload = {"identity": alice_dn, "dns": ["cn=stale-old-connection,dc=example,dc=org"]}
    coord.pending.register(
        "req-late-alice-a",
        conn_a,
        alice_a,
        query_fingerprint=query.fingerprint,
        snapshot_id=first.snapshot.snapshot_id,
        payload=late_payload,
        ttl_seconds=30,
    )

    moved_dn = f"cn=user-0000,{query.base_dn}"
    env.catalog_a.update_entry(moved_dn, attributes={"cn": ["zzz-moved-user"]})
    env.catalog_b.update_entry(moved_dn, attributes={"cn": ["zzz-moved-user"]})

    recovery_started = time.perf_counter()
    env.cluster.failover("replica-b", term=2)
    coord.auth.close_connection(conn_a.connection_id)

    conn_b = coord.auth.open_connection("replica-b")
    sasl = coord.auth.begin_sasl(conn_b, alice_dn, mechanism="SCRAM-SHA-256", steps=2)
    _expect_error(
        report,
        "search_blocked_during_sasl_stage_one",
        lambda: coord.start_search(sasl, query),
        Exception,
    )
    coord.auth.continue_sasl(sasl.bind_id, "client-response-1")
    _expect_error(
        report,
        "search_blocked_during_sasl_stage_two",
        lambda: coord.start_search(sasl, query),
        Exception,
    )
    alice_b = coord.auth.complete_sasl(sasl.bind_id)

    _expect_error(
        report,
        "delayed_old_bind_response_fenced",
        lambda: coord.pending.deliver("req-late-alice-a", alice_b),
        StaleResponseError,
        detail_contains="previous connection/bind generation",
    )

    _expect_error(
        report,
        "old_cookie_direct_use_on_new_connection_rejected",
        lambda: coord.next_page(alice_b, alice_continue_cookie, query),
        CursorBindingError,
        detail_contains="different user",
    )

    coord.snapshots.replicate(first.snapshot, "replica-b")
    migration, resumed_page = coord.resume_next_page(alice_continue_cookie, alice_b, query)
    recovery_seconds = time.perf_counter() - recovery_started
    report.recovery_seconds = recovery_seconds
    report.add(
        "failover_resumes_same_explainable_snapshot",
        resumed_page.snapshot.digest == first.snapshot.digest
        and resumed_page.result.offset == 32
        and migration.new_record.context.connection_id == conn_b.connection_id,
        f"recovery_ms={recovery_seconds * 1000:.3f}; offset={resumed_page.result.offset}; "
        f"digest_match={resumed_page.snapshot.digest == first.snapshot.digest}",
        {"recovery_seconds": recovery_seconds},
    )

    suffix_pages = coord.collect_pages(alice_b, resumed_page, query)
    all_pages = [first.result.entries, page2.result.entries] + suffix_pages
    collected_dns = [entry.dn for page in all_pages for entry in page]
    expected_dns = list(first.snapshot.ordered_dns)
    duplicates = sorted({dn for dn in collected_dns if collected_dns.count(dn) > 1})
    report.add(
        "pinned_snapshot_has_no_duplicate_or_missing_after_move",
        collected_dns == expected_dns and not duplicates and len(collected_dns) == entry_count,
        f"returned={len(collected_dns)} expected={len(expected_dns)} duplicates={duplicates}",
        {"duplicates": duplicates, "returned": len(collected_dns)},
    )

    current_order = [entry.dn for entry in order_entries(env.catalog_a.query(query), query)]
    report.add(
        "live_update_moved_sort_order_but_snapshot_did_not",
        current_order[0] != expected_dns[0] and expected_dns[0] == moved_dn,
        f"snapshot_first={expected_dns[0]} live_first={current_order[0]}",
    )

    loop_trace = coord.referrals.follow(
        "ldap://b.example:389/dc=example,dc=org",
        max_hops=4,
    )
    report.add(
        "referral_a_b_loop_detected",
        loop_trace.status == "loop_detected" and len(loop_trace.cycle) >= 3,
        " -> ".join(loop_trace.cycle),
        {"cycle": list(loop_trace.cycle)},
    )
    repeated_loop = coord.referrals.follow("ldap://b.example:389/dc=example,dc=org")
    report.add(
        "referral_chain_deduplicated",
        repeated_loop.deduplicated and repeated_loop.status == "loop_detected",
        f"deduplicated={repeated_loop.deduplicated}",
    )

    revoked_trace = coord.referrals.follow(
        "ldap://a.example:389/cn=old-alias,ou=aliases,dc=example,dc=org"
    )
    report.add(
        "revoked_alias_target_blocked",
        revoked_trace.status == "revoked_target"
        and any(hop.decision == "revoked" for hop in revoked_trace.hops),
        revoked_trace.hops[-1].detail if revoked_trace.hops else "",
    )

    partner_trace = coord.referrals.follow(
        f"ldap://a.example:389/{PARTNERS_BASE}",
        max_hops=4,
    )
    report.add(
        "valid_referral_reaches_terminal_replica",
        partner_trace.ok and partner_trace.terminal_replica_id == "replica-b",
        f"status={partner_trace.status} terminal={partner_trace.terminal_replica_id}",
    )

    partner_query = QuerySpec(
        base_dn=PARTNERS_BASE,
        filter_text="(objectClass=person)",
        page_size=10,
        sort_keys=(SortKey("cn"),),
    )
    partner_first = coord.start_search(alice_b, partner_query)
    partner_pages = coord.collect_pages(alice_b, partner_first, partner_query)
    partner_dns = [entry.dn for page in partner_pages for entry in page]
    report.add(
        "referral_target_query_serves_independent_partition",
        len(partner_dns) == 6 and len(set(partner_dns)) == 6,
        f"partner_entries={len(partner_dns)}",
    )

    other_query = QuerySpec(
        base_dn=OTHER_BASE,
        filter_text="(objectClass=person)",
        page_size=10,
        sort_keys=(SortKey("cn"),),
    )
    other_first = coord.start_search(alice_b, other_query)
    other_pages = coord.collect_pages(alice_b, other_first, other_query)
    other_dns = [entry.dn for page in other_pages for entry in page]
    report.add(
        "unaffected_partition_on_failover_target_normal",
        len(other_dns) == 12 and len(set(other_dns)) == 12,
        f"other_entries={len(other_dns)}",
    )

    conn_bob_a2 = coord.auth.open_connection("replica-a")
    bob_a2 = coord.auth.simple_bind(conn_bob_a2, bob_dn)
    bob_other_first = coord.start_search(bob_a2, other_query)
    bob_other_pages = coord.collect_pages(bob_a2, bob_other_first, other_query)
    bob_other_dns = [entry.dn for page in bob_other_pages for entry in page]
    report.add(
        "unaffected_user_and_old_replica_continue_serving",
        len(bob_other_dns) == 12 and len(set(bob_other_dns)) == 12,
        f"bob_other_entries={len(bob_other_dns)}",
    )

    memory_ok, memory_stats = _memory_within_limits(coord)
    report.memory_ok = memory_ok
    report.memory_stats = memory_stats
    report.add(
        "all_in_memory_registries_within_hard_limits",
        memory_ok,
        f"cache_count={memory_stats['cache_count']} violations={len(memory_stats['violations'])}",
    )
    report.add(
        "recovery_within_three_seconds",
        report.recovery_seconds <= 3.0,
        f"recovery_seconds={report.recovery_seconds:.6f}",
    )
    return report
