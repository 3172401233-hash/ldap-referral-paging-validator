"""Paired steady-state benchmark for safe and naive LDAP paging."""

from __future__ import annotations

import gc
import time
from dataclasses import dataclass

from .factory import ALICE_PRINCIPAL, build_environment
from .metrics import median, percentile
from .models import QuerySpec, ResourceLimits, SortKey, order_entries
from .scenario import ChaosReport, run_chaos_validation


@dataclass
class PerformanceResult:
    baseline_queries_per_second: float
    safe_queries_per_second: float
    throughput_ratio: float
    baseline_p99_ms: float
    safe_p99_ms: float
    p99_ratio: float
    recovery_seconds: float
    memory_ok: bool
    throughput_floor: float = 0.75
    p99_growth_limit: float = 0.15
    recovery_limit_seconds: float = 3.0

    @property
    def throughput_passed(self) -> bool:
        return self.throughput_ratio >= self.throughput_floor

    @property
    def p99_passed(self) -> bool:
        return self.p99_ratio <= 1.0 + self.p99_growth_limit

    @property
    def recovery_passed(self) -> bool:
        return self.recovery_seconds <= self.recovery_limit_seconds

    @property
    def passed(self) -> bool:
        return (
            self.throughput_passed
            and self.p99_passed
            and self.recovery_passed
            and self.memory_ok
        )

    def lines(self) -> list[str]:
        return [
            f"baseline_query_throughput={self.baseline_queries_per_second:.1f} queries/s",
            f"safe_query_throughput={self.safe_queries_per_second:.1f} queries/s",
            f"throughput_ratio={self.throughput_ratio:.3f} (floor {self.throughput_floor:.2f})",
            f"baseline_page_p99={self.baseline_p99_ms:.3f} ms",
            f"safe_page_p99={self.safe_p99_ms:.3f} ms",
            f"p99_ratio={self.p99_ratio:.3f} (allowed growth {self.p99_growth_limit:.0%})",
            f"recovery_seconds={self.recovery_seconds:.6f} (limit {self.recovery_limit_seconds:.0f}s)",
            f"memory_within_hard_limits={self.memory_ok}",
        ]


def _workload_query(entry_count: int, page_size: int) -> QuerySpec:
    return QuerySpec(
        base_dn="ou=users,dc=example,dc=org",
        filter_text="(objectClass=person)",
        attributes=("cn", "uid", "mail"),
        page_size=page_size,
        sort_keys=(SortKey("cn"), SortKey("uid")),
    )


def _run_naive_traversals(
    env, query: QuerySpec, traversals: int
) -> tuple[float, list[float], int, list[float]]:
    catalog = env.catalog_a
    samples_ms: list[float] = []
    query_samples_ms: list[float] = []
    page_count = 0
    started = time.perf_counter()
    for _ in range(traversals):
        query_started = time.perf_counter()
        first_started = time.perf_counter()
        matches = order_entries(catalog.query(query), query)
        offset = 0
        while offset < len(matches):
            if offset == 0:
                page = [entry.copy() for entry in matches[offset : offset + query.page_size]]
                samples_ms.append((time.perf_counter() - first_started) * 1000.0)
            else:
                sample_started = time.perf_counter()
                page = [entry.copy() for entry in matches[offset : offset + query.page_size]]
                samples_ms.append((time.perf_counter() - sample_started) * 1000.0)
            offset += len(page)
            page_count += 1
        query_samples_ms.append((time.perf_counter() - query_started) * 1000.0)
    elapsed = time.perf_counter() - started
    return elapsed, samples_ms, page_count, query_samples_ms


def _run_safe_traversals(
    env, query: QuerySpec, traversals: int
) -> tuple[float, list[float], int, list[float]]:
    coord = env.coordinator
    connection = coord.auth.open_connection("replica-a")
    session = coord.auth.simple_bind(connection, ALICE_PRINCIPAL)
    samples_ms: list[float] = []
    query_samples_ms: list[float] = []
    page_count = 0
    started = time.perf_counter()
    for _ in range(traversals):
        query_started = time.perf_counter()
        sample_started = time.perf_counter()
        outcome = coord.start_search(session, query)
        samples_ms.append((time.perf_counter() - sample_started) * 1000.0)
        page_count += 1
        current = outcome
        while current.result.cookie:
            sample_started = time.perf_counter()
            current = coord.next_page(session, current.result.cookie, query)
            samples_ms.append((time.perf_counter() - sample_started) * 1000.0)
            page_count += 1
        query_samples_ms.append((time.perf_counter() - query_started) * 1000.0)
    elapsed = time.perf_counter() - started
    return elapsed, samples_ms, page_count, query_samples_ms


def run_performance_benchmark(
    *,
    entry_count: int = 3000,
    page_size: int = 512,
    warmup_traversals: int = 3,
    rounds: int = 10,
    traversals_per_round: int = 10,
    chaos_report: ChaosReport | None = None,
    limits: ResourceLimits | None = None,
) -> PerformanceResult:
    if chaos_report is None:
        chaos_report = run_chaos_validation(limits or ResourceLimits(), entry_count=80)

    query = _workload_query(entry_count, page_size)
    baseline_env = build_environment(
        limits or ResourceLimits(),
        entry_count=entry_count,
        cookie_secret=b"benchmark-baseline",
    )
    safe_env = build_environment(
        limits or ResourceLimits(),
        entry_count=entry_count,
        cookie_secret=b"benchmark-safe",
    )

    _run_naive_traversals(baseline_env, query, warmup_traversals)
    _run_safe_traversals(safe_env, query, warmup_traversals)

    round_baseline_p99: list[float] = []
    round_safe_p99: list[float] = []
    round_p99_ratios: list[float] = []
    baseline_elapsed_total = 0.0
    safe_elapsed_total = 0.0
    total_traversals = 0
    baseline_pages = 0
    safe_pages = 0

    gc.collect()
    gc.disable()
    try:
        for _round in range(rounds):
            baseline_elapsed, baseline_samples, baseline_pages, _ = _run_naive_traversals(
                baseline_env, query, traversals_per_round
            )
            safe_elapsed, safe_samples, safe_pages, _ = _run_safe_traversals(
                safe_env, query, traversals_per_round
            )
            if baseline_pages != safe_pages:
                raise RuntimeError(
                    f"benchmark page counts differ: baseline={baseline_pages} safe={safe_pages}"
                )
            baseline_elapsed_total += baseline_elapsed
            safe_elapsed_total += safe_elapsed
            total_traversals += traversals_per_round
            round_baseline_p99.append(percentile(baseline_samples, 99.0))
            round_safe_p99.append(percentile(safe_samples, 99.0))
            round_p99_ratios.append(
                round_safe_p99[-1] / round_baseline_p99[-1]
                if round_baseline_p99[-1] > 0
                else 1.0
            )
    finally:
        gc.enable()

    baseline_rate = total_traversals / baseline_elapsed_total
    safe_rate = total_traversals / safe_elapsed_total
    throughput_ratio = baseline_elapsed_total / safe_elapsed_total
    baseline_p99 = median(round_baseline_p99)
    safe_p99 = median(round_safe_p99)
    p99_ratio = median(round_p99_ratios) if round_p99_ratios else 1.0

    return PerformanceResult(
        baseline_queries_per_second=baseline_rate,
        safe_queries_per_second=safe_rate,
        throughput_ratio=throughput_ratio,
        baseline_p99_ms=baseline_p99,
        safe_p99_ms=safe_p99,
        p99_ratio=p99_ratio,
        recovery_seconds=chaos_report.recovery_seconds,
        memory_ok=chaos_report.memory_ok,
    )
