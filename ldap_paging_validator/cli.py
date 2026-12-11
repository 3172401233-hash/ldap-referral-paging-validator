"""Command-line entry point for the LDAP validator."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from .benchmark import run_performance_benchmark
from .models import ResourceLimits
from .scenario import run_chaos_validation


def _print_report(report) -> None:
    for check in report.checks:
        marker = "[PASS]" if check.passed else "[FAIL]"
        detail = f" — {check.detail}" if check.detail else ""
        print(f"{marker} {check.name}{detail}")
    print(f"recovery_seconds={report.recovery_seconds:.6f}")
    print(f"memory_within_limits={report.memory_ok}")
    if not report.ok:
        print("failed_checks=" + ", ".join(check.name for check in report.failures()))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m ldap_paging_validator",
        description="Validate generation-safe LDAP paging and referral behavior.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser("validate", help="run chaos checks and SLO benchmark")
    validate.add_argument("--quick", action="store_true", help="use a smaller benchmark workload")
    benchmark = subparsers.add_parser("benchmark", help="run only performance and memory gates")
    benchmark.add_argument("--quick", action="store_true", help="use a smaller benchmark workload")
    args = parser.parse_args(argv)

    if args.command == "validate":
        report = run_chaos_validation(ResourceLimits())
        _print_report(report)
        if args.quick:
            performance = run_performance_benchmark(
                chaos_report=report,
                rounds=3,
                traversals_per_round=5,
            )
        else:
            performance = run_performance_benchmark(chaos_report=report)
        print("\n--- performance gates ---")
        for line in performance.lines():
            print(line)
        for name, passed in (
            ("throughput-75pct", performance.throughput_passed),
            ("p99-growth-15pct", performance.p99_passed),
            ("recovery-3s", performance.recovery_passed),
            ("memory-caps", performance.memory_ok),
        ):
            print(f"[{'PASS' if passed else 'FAIL'}] {name}")
        return 0 if report.ok and performance.passed else 1

    if args.command == "benchmark":
        if args.quick:
            result = run_performance_benchmark(
                rounds=3,
                traversals_per_round=5,
            )
        else:
            result = run_performance_benchmark()
        for line in result.lines():
            print(line)
        return 0 if result.passed else 1

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
