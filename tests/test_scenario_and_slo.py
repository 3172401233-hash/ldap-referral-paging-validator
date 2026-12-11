import unittest

from ldap_paging_validator.benchmark import PerformanceResult
from ldap_paging_validator.cli import main
from ldap_paging_validator.scenario import run_chaos_validation


class EndToEndScenarioTest(unittest.TestCase):
    def test_scripted_fault_interleaving_passes_all_checks(self) -> None:
        report = run_chaos_validation(entry_count=80)
        failed = [f"{check.name}: {check.detail}" for check in report.failures()]
        self.assertTrue(report.ok, msg="\n".join(failed))
        self.assertLess(report.recovery_seconds, 3.0)
        self.assertTrue(report.memory_ok)
        expected_names = {
            "cross_user_cookie_rejected",
            "search_blocked_during_sasl_stage_one",
            "delayed_old_bind_response_fenced",
            "referral_a_b_loop_detected",
            "revoked_alias_target_blocked",
            "pinned_snapshot_has_no_duplicate_or_missing_after_move",
            "all_in_memory_registries_within_hard_limits",
            "recovery_within_three_seconds",
        }
        actual_names = {check.name for check in report.checks}
        self.assertTrue(expected_names.issubset(actual_names))

    def test_cli_help_exits_cleanly(self) -> None:
        with self.assertRaises(SystemExit) as context:
            main(["--help"])
        self.assertEqual(context.exception.code, 0)


class SLOThresholdTest(unittest.TestCase):
    def test_performance_gate_uses_task_thresholds(self) -> None:
        passing = PerformanceResult(
            baseline_queries_per_second=100.0,
            safe_queries_per_second=80.0,
            throughput_ratio=0.80,
            baseline_p99_ms=10.0,
            safe_p99_ms=11.0,
            p99_ratio=1.10,
            recovery_seconds=0.01,
            memory_ok=True,
        )
        self.assertTrue(passing.passed)

        slow_throughput = PerformanceResult(
            100, 70, 0.70, 10, 10, 1.0, 0.01, True
        )
        self.assertFalse(slow_throughput.throughput_passed)
        self.assertFalse(slow_throughput.passed)

        slow_p99 = PerformanceResult(
            100, 90, 0.90, 10, 12, 1.20, 0.01, True
        )
        self.assertFalse(slow_p99.p99_passed)
        self.assertFalse(slow_p99.passed)

        slow_recovery = PerformanceResult(
            100, 90, 0.90, 10, 11, 1.10, 3.5, True
        )
        self.assertFalse(slow_recovery.recovery_passed)
        self.assertFalse(slow_recovery.passed)


if __name__ == "__main__":
    unittest.main()
