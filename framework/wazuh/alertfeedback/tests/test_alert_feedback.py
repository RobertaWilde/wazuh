"""Acceptance tests for the false-positive feedback closed loop.

Run directly with the system interpreter (no third-party dependencies)::

    python3 framework/wazuh/alertfeedback/tests/test_alert_feedback.py -v

or via unittest discovery from ``framework/``::

    python3 -m unittest wazuh.alertfeedback.tests.test_alert_feedback -v

Every requirement from the task is asserted here with concrete numbers:
the four suppression/revocation paths and their alert volumes, rejection
observability for forged requests, idempotent duplicate revocation,
concurrency with 100 analysts, the hard table cap, and the <= 1.05x
decision-overhead gate against a linear-scan baseline.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

TEST_FILE = Path(__file__).resolve()
PACKAGE_DIR = TEST_FILE.parents[1]          # framework/wazuh/alertfeedback
FRAMEWORK_DIR = TEST_FILE.parents[3]        # framework
if str(FRAMEWORK_DIR) not in sys.path:
    sys.path.insert(0, str(FRAMEWORK_DIR))

from wazuh.alertfeedback import (  # noqa: E402
    ABSOLUTE_MAX_ENTRIES,
    AlertFeedbackGate,
    AlertFeedbackPipeline,
    HmacAuthenticator,
)
from wazuh.alertfeedback import benchmark as bench_mod  # noqa: E402

CLI_PATH = PACKAGE_DIR / "pipeline.py"
BENCH_PATH = PACKAGE_DIR / "benchmark.py"


def make_alert(alert_id: str, rule_id: str, **extra) -> dict:
    alert = {
        "id": alert_id,
        "rule": {"id": rule_id, "description": f"rule {rule_id}"},
        "agent": {"id": "001", "name": "web-01"},
        "location": "/var/log/auth.log",
        "full_log": f"alert {alert_id} from 10.0.0.6",
    }
    alert.update(extra)
    return alert


def action_counts(pipeline: AlertFeedbackPipeline, alerts: list[dict]) -> dict:
    actions = [item["action"] for item in pipeline.feed(alerts)]
    return {"emit": actions.count("emit"), "suppress": actions.count("suppress"),
            "actions": actions}


class FakeClock:
    def __init__(self, value: float = 1_700_000_000.0):
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> float:
        self.value += seconds
        return self.value


class TestSingleSuppressionPath(unittest.TestCase):
    """Path 1: single-alert suppression volume."""

    def test_single_alert_id_suppresses_only_target_and_replays(self):
        gate = AlertFeedbackGate()
        pipeline = AlertFeedbackPipeline(gate)
        stream = [make_alert(f"A{i}", "1001") for i in range(1, 11)]

        baseline = action_counts(pipeline, stream)
        self.assertEqual(baseline["emit"], 10)
        self.assertEqual(baseline["suppress"], 0)

        result = gate.submit({"analyst_id": "alice", "kind": "single",
                              "alert_id": "A4", "reason": "confirmed false positive"})
        self.assertTrue(result.accepted, result.message)
        self.assertIsNotNone(result.suppression_id)

        replay_stream = stream + [dict(stream[3])]
        counts = action_counts(pipeline, replay_stream)
        self.assertEqual(counts["suppress"], 2, "A4 and its replay must be suppressed")
        self.assertEqual(counts["emit"], 9, "the other nine alerts must be emitted")

        decisions = [gate.decide(alert) for alert in replay_stream]
        suppressed_ids = {d.suppression_id for d in decisions if d.suppressed}
        self.assertEqual(len(suppressed_ids), 1)
        self.assertEqual(suppressed_ids.pop(), result.suppression_id)
        for alert, decision in zip(replay_stream, decisions):
            if alert["id"] != "A4":
                self.assertFalse(decision.suppressed)

    def test_single_fingerprint_suppresses_identical_content(self):
        gate = AlertFeedbackGate()
        pipeline = AlertFeedbackPipeline(gate)
        gate.submit({"analyst_id": "alice", "kind": "single",
                     "fingerprint": "fp-fixed-value"})
        same_fp = [make_alert("X1", "1002", fingerprint="fp-fixed-value"),
                   make_alert("X2", "1002", fingerprint="fp-fixed-value")]
        other_fp = [make_alert("Y1", "1002", fingerprint="fp-other")]
        self.assertEqual(action_counts(pipeline, same_fp)["suppress"], 2)
        self.assertEqual(action_counts(pipeline, other_fp)["emit"], 1)


class TestRuleSuppressionPath(unittest.TestCase):
    """Path 2: rule-level suppression keyed only by rule.id."""

    def test_rule_suppression_volume_by_rule(self):
        gate = AlertFeedbackGate()
        pipeline = AlertFeedbackPipeline(gate)
        alerts = ([make_alert(f"R2-{i}", "2002", agent={"id": f"00{i}"},
                              location=f"/var/log/svc{i}.log")
                   for i in range(4)]
                  + [make_alert(f"R1-{i}", "2001") for i in range(4)]
                  + [make_alert(f"R3-{i}", "2003") for i in range(4)])

        result = gate.submit({"analyst_id": "bob", "kind": "rule",
                              "rule_id": "2002"})
        self.assertTrue(result.accepted)

        counts = action_counts(pipeline, alerts)
        self.assertEqual(counts["suppress"], 4)
        self.assertEqual(counts["emit"], 8)

        for alert in alerts:
            decision = gate.decide(alert)
            if alert["rule"]["id"] == "2002":
                self.assertTrue(decision.suppressed)
                self.assertEqual(decision.kind, "rule")
                self.assertEqual(decision.suppression_id, result.suppression_id)
            else:
                self.assertFalse(decision.suppressed)

    def test_duplicate_rule_submission_is_idempotent_by_request_id(self):
        gate = AlertFeedbackGate()
        payload = {"analyst_id": "bob", "kind": "rule", "rule_id": "2002",
                   "request_id": "rule-feedback-2002"}
        first = gate.submit(payload)
        second = gate.submit(payload)
        self.assertTrue(first.accepted)
        self.assertTrue(second.accepted)
        self.assertTrue(second.duplicate)
        self.assertEqual(first.suppression_id, second.suppression_id)
        self.assertEqual(gate.stats()["table_size"], 1)


class TestTimeWindowSuppressionPath(unittest.TestCase):
    """Path 3: window suppression inside the interval, recovery after expiry."""

    def test_window_covers_interval_and_expires_at_boundary(self):
        clock = FakeClock(1_000.0)
        gate = AlertFeedbackGate(clock=clock)
        pipeline = AlertFeedbackPipeline(gate)
        result = gate.submit({"analyst_id": "carol", "kind": "window",
                              "signature": "class-ssh-scan", "ttl_seconds": 100})
        self.assertTrue(result.accepted)
        self.assertEqual(gate.stats()["active_by_kind"].get("window"), 1)

        inside = [make_alert(f"W-in-{i}", "3001", signature="class-ssh-scan")
                  for i in range(20)]
        counts_inside = action_counts(pipeline, inside)
        self.assertEqual(counts_inside["suppress"], 20)
        self.assertEqual(counts_inside["emit"], 0)

        clock.advance(99)
        self.assertTrue(gate.decide(make_alert("W-edge", "3001",
                                               signature="class-ssh-scan")).suppressed)

        clock.advance(1)
        boundary = gate.decide(make_alert("W-boundary", "3001",
                                          signature="class-ssh-scan"))
        self.assertFalse(boundary.suppressed)

        after = [make_alert(f"W-out-{i}", "3001", signature="class-ssh-scan")
                 for i in range(5)]
        counts_after = action_counts(pipeline, after)
        self.assertEqual(counts_after["emit"], 5)
        self.assertEqual(counts_after["suppress"], 0)
        self.assertEqual(gate.stats()["table_size"], 0, "expired window must be reclaimed")

    def test_explicit_expires_at_window(self):
        clock = FakeClock(5_000.0)
        gate = AlertFeedbackGate(clock=clock)
        result = gate.submit({"analyst_id": "carol", "kind": "window",
                              "signature": "class-maint",
                              "expires_at": 5_060.0})
        self.assertTrue(result.accepted)
        self.assertAlmostEqual(result.entry["expires_at"], 5_060.0)
        clock.advance(60)
        self.assertFalse(gate.decide(make_alert("M1", "3002",
                                                signature="class-maint")).suppressed)


class TestRevokePath(unittest.TestCase):
    """Path 4: revocation restores volume; duplicate revocation is idempotent."""

    def test_revoke_restores_volume_and_duplicate_revoke_is_idempotent(self):
        gate = AlertFeedbackGate()
        pipeline = AlertFeedbackPipeline(gate)
        alerts = [make_alert(f"V-{i}", "4001") for i in range(6)]
        submission = gate.submit({"analyst_id": "dave", "kind": "rule",
                                  "rule_id": "4001"})
        self.assertEqual(action_counts(pipeline, alerts)["suppress"], 6)

        first = gate.revoke(submission.suppression_id, analyst_id="dave")
        self.assertEqual(first.status, "revoked")
        self.assertTrue(first.revoked)

        duplicate = gate.revoke(submission.suppression_id, analyst_id="dave")
        self.assertEqual(duplicate.status, "not_found")
        self.assertFalse(duplicate.revoked)

        unknown = gate.revoke("sup-does-not-exist-000000000000")
        self.assertEqual(unknown.status, "not_found")

        again = gate.revoke(submission.suppression_id)
        self.assertEqual(again.status, "not_found")

        counts = action_counts(pipeline, alerts)
        self.assertEqual(counts["emit"], 6)
        self.assertEqual(counts["suppress"], 0)
        stats = gate.stats()["counters"]
        self.assertEqual(stats["revoked"], 1)
        self.assertEqual(stats["revoke_missing"], 3)
        self.assertEqual(gate.stats()["table_size"], 0)

    def test_revoke_by_key(self):
        gate = AlertFeedbackGate()
        gate.submit({"analyst_id": "dave", "kind": "window",
                     "signature": "sig-revoke-key", "ttl_seconds": 3600})
        result = gate.revoke(kind="window", match_key="window:sig:sig-revoke-key")
        self.assertEqual(result.status, "revoked")
        self.assertFalse(gate.decide(make_alert("K1", "4002",
                                               signature="sig-revoke-key")).suppressed)

    def test_revoke_with_bad_arguments_does_not_raise(self):
        gate = AlertFeedbackGate()
        self.assertEqual(gate.revoke(None).status, "invalid")
        self.assertEqual(gate.revoke("").status, "invalid")
        self.assertEqual(gate.revoke(12345).status, "invalid")
        self.assertEqual(gate.revoke(kind="rule").status, "invalid")


class TestForgedRequestsRejectedAndObservable(unittest.TestCase):
    """Forged/malformed requests never crash and every rejection is observable."""

    FORGED_PAYLOADS = [
        None,
        42,
        "not-a-mapping",
        [],
        {},
        {"kind": "drop_everything", "analyst_id": "attacker"},
        {"kind": "RULE", "analyst_id": "attacker"},
        {"kind": "rule"},
        {"kind": "rule", "rule_id": ""},
        {"kind": "rule", "rule_id": "../etc/passwd", "analyst_id": "attacker"},
        {"kind": "rule", "rule_id": "a" * 200},
        {"kind": "rule", "rule_id": ["5710"], "analyst_id": "attacker"},
        {"kind": "rule", "rule_id": {"$ne": None}},
        {"kind": "window", "signature": "s", "ttl_seconds": -1},
        {"kind": "window", "signature": "s", "ttl_seconds": 0},
        {"kind": "window", "signature": "s", "ttl_seconds": 10 ** 12},
        {"kind": "window", "signature": "s", "ttl_seconds": "3600"},
        {"kind": "window", "signature": "s", "ttl_seconds": True},
        {"kind": "window", "signature": "s", "ttl_seconds": float("nan")},
        {"kind": "single"},
        {"kind": "single", "alert_id": "bad id with spaces!"},
        {"kind": "single", "fingerprint": "x\nFAKE-LOG-LINE"},
        {"kind": "rule", "rule_id": "5710", "analyst_id": "a\x00b"},
    ]

    def test_all_forged_payloads_are_rejected_and_recorded(self):
        gate = AlertFeedbackGate()
        for payload in self.FORGED_PAYLOADS:
            with self.subTest(payload=repr(payload)[:120]):
                result = gate.submit(payload)
                self.assertFalse(result.accepted,
                                 f"forged request accepted: {payload!r} -> {result}")
                self.assertIsNone(result.suppression_id)
                self.assertNotEqual(result.code, "accepted")

        stats = gate.stats()
        self.assertGreaterEqual(stats["counters"]["rejected_total"],
                                len(self.FORGED_PAYLOADS))
        rejections = gate.recent_rejections(1000)
        self.assertGreaterEqual(len(rejections), len(self.FORGED_PAYLOADS))
        codes = {item["code"] for item in rejections}
        self.assertTrue(codes & {"invalid_kind", "invalid_field",
                                "missing_target", "out_of_range",
                                "invalid_request"})

        good = gate.submit({"analyst_id": "legit", "kind": "rule",
                            "rule_id": "9999"})
        self.assertTrue(good.accepted, good.message)
        self.assertTrue(gate.decide(make_alert("OK1", "9999")).suppressed)

    def test_rejection_is_emitted_to_logger(self):
        gate = AlertFeedbackGate()
        with self.assertLogs("wazuh.alertfeedback", level=logging.WARNING) as logs:
            result = gate.submit({"kind": "rule", "rule_id": "../evil"})
        self.assertFalse(result.accepted)
        self.assertTrue(any("alertfeedback rejection" in line for line in logs.output))

    def test_audit_sink_receives_rejections_and_sink_failure_is_isolated(self):
        received = []

        def sink(record):
            received.append(record)

        gate = AlertFeedbackGate(audit_sink=sink)
        gate.submit({"kind": "rule", "rule_id": "../evil"})
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].code, "invalid_field")

        def broken_sink(record):
            raise RuntimeError("audit pipeline down")

        resilient = AlertFeedbackGate(audit_sink=broken_sink)
        result = resilient.submit({"kind": "rule", "rule_id": "../evil"})
        self.assertFalse(result.accepted)
        self.assertEqual(resilient.stats()["counters"]["rejected_total"], 1)

    def test_hmac_authenticator_rejects_forged_tokens(self):
        authenticator = HmacAuthenticator("shared-secret")
        gate = AlertFeedbackGate(authenticator=authenticator)
        payload = {"analyst_id": "alice", "kind": "rule", "rule_id": "5710"}

        no_token = gate.submit(payload)
        self.assertFalse(no_token.accepted)
        self.assertEqual(no_token.code, "forged_credential")

        forged = dict(payload, auth_token="0" * 64)
        bad_signature = gate.submit(forged)
        self.assertFalse(bad_signature.accepted)
        self.assertEqual(bad_signature.code, "forged_credential")

        valid = dict(payload, auth_token=authenticator.sign(payload))
        accepted = gate.submit(valid)
        self.assertTrue(accepted.accepted, accepted.message)
        self.assertTrue(gate.decide(make_alert("H1", "5710")).suppressed)

    def test_rejection_ring_is_bounded_while_counter_is_exact(self):
        gate = AlertFeedbackGate()
        for _ in range(3000):
            gate.submit({"kind": "bogus-kind"})
        self.assertEqual(gate.stats()["counters"]["rejected_total"], 3000)
        self.assertEqual(len(gate.recent_rejections(100_000)), 2000)


class TestHardCap(unittest.TestCase):
    """Hard occupancy cap: len(table) <= max_entries on every path."""

    def test_lru_eviction_keeps_cap_and_newest_survive(self):
        gate = AlertFeedbackGate(max_entries=32)
        for index in range(200):
            result = gate.submit({"analyst_id": "cap-test", "kind": "rule",
                                  "rule_id": f"rule-{index}"})
            self.assertTrue(result.accepted)

        stats = gate.stats()
        self.assertEqual(stats["table_size"], 32)
        self.assertLessEqual(stats["table_size"], 32)
        self.assertEqual(stats["counters"]["evicted"], 168)
        gate.debug_invariants()

        self.assertTrue(gate.decide(make_alert("new", "rule-199")).suppressed)
        self.assertFalse(gate.decide(make_alert("old", "rule-0")).suppressed)
        self.assertTrue(gate.decide(make_alert("recent", "rule-190")).suppressed)

    def test_reject_policy_returns_table_full_and_recovery_after_revoke(self):
        gate = AlertFeedbackGate(max_entries=4, eviction_policy="reject")
        first_ids = []
        for index in range(4):
            result = gate.submit({"analyst_id": "cap", "kind": "rule",
                                  "rule_id": f"full-{index}"})
            self.assertTrue(result.accepted)
            first_ids.append(result.suppression_id)

        overflow = gate.submit({"analyst_id": "cap", "kind": "rule",
                                "rule_id": "full-overflow"})
        self.assertFalse(overflow.accepted)
        self.assertEqual(overflow.code, "table_full")
        self.assertEqual(gate.stats()["table_size"], 4)
        self.assertTrue(any(item["code"] == "table_full"
                            for item in gate.recent_rejections()))

        self.assertEqual(gate.revoke(first_ids[0]).status, "revoked")
        retry = gate.submit({"analyst_id": "cap", "kind": "rule",
                             "rule_id": "full-overflow"})
        self.assertTrue(retry.accepted)
        self.assertEqual(gate.stats()["table_size"], 4)
        gate.debug_invariants()

    def test_expired_windows_are_reclaimed_to_free_capacity(self):
        clock = FakeClock(1_000.0)
        gate = AlertFeedbackGate(max_entries=5, clock=clock)
        for index in range(5):
            result = gate.submit({"analyst_id": "cap", "kind": "window",
                                  "signature": f"exp-sig-{index}", "ttl_seconds": 10})
            self.assertTrue(result.accepted)
        clock.advance(1_000)
        sixth = gate.submit({"analyst_id": "cap", "kind": "window",
                             "signature": "new-sig", "ttl_seconds": 10})
        self.assertTrue(sixth.accepted)
        stats = gate.stats()
        self.assertEqual(stats["table_size"], 1)
        self.assertGreaterEqual(stats["counters"]["expired_reclaimed"], 5)

    def test_max_entries_is_clamped_to_absolute_hard_limit(self):
        gate = AlertFeedbackGate(max_entries=10 ** 12)
        self.assertEqual(gate.stats()["max_entries"], ABSOLUTE_MAX_ENTRIES)
        with self.assertRaises(ValueError):
            AlertFeedbackGate(max_entries=0)


class TestConcurrency(unittest.TestCase):
    """100 analysts operating concurrently: no errors, no races, cap holds."""

    def test_100_analysts_mixed_operations_no_race(self):
        analysts = 100
        operations = 25
        cap = 5_000
        gate = AlertFeedbackGate(max_entries=cap)
        errors: list[str] = []
        errors_lock = threading.Lock()
        cap_violations: list[int] = []
        stop_sampler = threading.Event()
        barrier = threading.Barrier(analysts)
        accepted_ids: list[str] = []
        ids_lock = threading.Lock()
        hot = gate.submit({"analyst_id": "seed", "kind": "rule",
                           "rule_id": "conc-hot-rule"})
        self.assertTrue(hot.accepted)

        def sample_cap() -> None:
            while not stop_sampler.wait(0.002):
                size = gate.stats()["table_size"]
                if size > cap:
                    cap_violations.append(size)

        sampler = threading.Thread(target=sample_cap, daemon=True)
        sampler.start()

        def analyst(index: int) -> None:
            try:
                barrier.wait()
                for op in range(operations):
                    action = (index + op) % 6
                    if action == 0:
                        result = gate.submit({
                            "analyst_id": f"analyst-{index}",
                            "kind": "rule",
                            "rule_id": f"conc-rule-{index}-{op}",
                        })
                        if not result.accepted:
                            raise AssertionError(f"valid submit rejected: {result.code}")
                        with ids_lock:
                            accepted_ids.append(result.suppression_id)
                    elif action == 1:
                        result = gate.submit({
                            "analyst_id": f"analyst-{index}",
                            "kind": "rule", "rule_id": "conc-shared",
                            "request_id": "conc-shared-request",
                        })
                        if not result.accepted:
                            raise AssertionError("shared submit rejected")
                    elif action == 2:
                        gate.submit({"kind": "rule", "rule_id": "../forged",
                                     "analyst_id": f"analyst-{index}"})
                    elif action == 3:
                        with ids_lock:
                            candidate = accepted_ids[-1] if accepted_ids else None
                        if candidate:
                            gate.revoke(candidate, analyst_id=f"analyst-{index}")
                            gate.revoke(candidate, analyst_id=f"analyst-{index}")
                    elif action == 4:
                        gate.decide(make_alert(f"c-{index}-{op}", "conc-hot-rule"))
                    else:
                        gate.revoke("sup-missing-concurrency")
            except Exception as error:  # noqa: BLE001
                with errors_lock:
                    errors.append(f"analyst-{index}: {type(error).__name__}: {error}")

        threads = [threading.Thread(target=analyst, args=(i,)) for i in range(analysts)]
        started = time.perf_counter()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            self.assertFalse(thread.is_alive(), "worker thread timed out")
        elapsed = time.perf_counter() - started
        stop_sampler.set()
        sampler.join(timeout=5)

        self.assertEqual(errors, [], f"concurrent errors: {errors[:5]}")
        self.assertEqual(cap_violations, [], f"cap violations: {cap_violations[:5]}")
        gate.debug_invariants()
        stats = gate.stats()
        self.assertLessEqual(stats["table_size"], cap)
        counters = stats["counters"]
        self.assertEqual(counters["accepted"] + counters["rejected_total"],
                         counters["submit_calls"], "submit counters must conserve")
        self.assertEqual(counters["suppressed"] + counters["passed"],
                         counters["decisions"], "decision counters must conserve")
        self.assertGreater(counters["submit_calls"], 1_000)
        self.assertGreater(counters["suppressed"], 0,
                           "concurrent decisions must hit the hot suppression")
        print(f"\n[concurrency] 100 analysts x {operations} ops in {elapsed:.2f}s, "
              f"table={stats['table_size']}, accepted={counters['accepted']}, "
              f"rejected={counters['rejected_total']}")

    def test_concurrent_duplicate_submissions_create_one_entry(self):
        gate = AlertFeedbackGate()
        thread_count = 60
        barrier = threading.Barrier(thread_count)
        results: list = []
        results_lock = threading.Lock()
        expected_id = AlertFeedbackGate._deterministic_id("same-request-1")

        def worker() -> None:
            barrier.wait()
            result = gate.submit({"analyst_id": "many", "kind": "rule",
                                  "rule_id": "same-rule-key",
                                  "request_id": "same-request-1"})
            with results_lock:
                results.append(result)

        threads = [threading.Thread(target=worker) for _ in range(thread_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        self.assertEqual(len(results), thread_count)
        self.assertTrue(all(result.accepted for result in results))
        self.assertTrue(all(result.suppression_id == expected_id for result in results))
        same_key = [entry for entry in gate.table.entries_snapshot()
                    if entry["match_key"] == "rule:same-rule-key"]
        self.assertEqual(len(same_key), 1)
        gate.debug_invariants()


class TestPerformanceOverheadGate(unittest.TestCase):
    """Decision overhead must be within 1.05x of the linear baseline."""

    def test_decision_cost_within_1_05x_baseline(self):
        report = bench_mod.run_benchmark(iterations=30_000, rounds=5, table_size=256)
        print(f"\n[perf] {json.dumps(report, ensure_ascii=False)}")
        self.assertTrue(report["gate_passes_1_05"],
                        f"ratio {report['ratio_gate_over_baseline']} > 1.05; "
                        f"gate={report['gate_best_ns_per_decision']}ns "
                        f"baseline={report['baseline_best_ns_per_decision']}ns")
        self.assertLess(report["gate_best_ns_per_decision"], 10_000,
                        "one decision must stay under 10us")

    def test_benchmark_cli_check_passes(self):
        proc = subprocess.run(
            [sys.executable, str(BENCH_PATH), "--check", "--quick"],
            cwd=str(FRAMEWORK_DIR), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0,
                         f"benchmark --check failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("PERF GATE PASS", proc.stdout)


class TestPipelineBridgeAndCLI(unittest.TestCase):
    """Direct call surface: in-process pipeline and JSONL bridge CLI."""

    def test_pipeline_envelope_actions(self):
        pipeline = AlertFeedbackPipeline()
        pipeline.gate.submit({"analyst_id": "ops", "kind": "rule", "rule_id": "7777"})
        suppressed = pipeline.handle_alert(make_alert("p1", "7777"))
        emitted = pipeline.handle_alert(make_alert("p2", "8888"))
        self.assertEqual(suppressed["action"], "suppress")
        self.assertTrue(suppressed["suppressed"])
        self.assertEqual(emitted["action"], "emit")
        self.assertFalse(emitted["suppressed"])
        self.assertEqual(pipeline.counts()["suppressed"], 1)
        self.assertEqual(pipeline.counts()["emitted"], 1)

    def test_demo_cli_prints_four_path_counts(self):
        proc = subprocess.run([sys.executable, str(CLI_PATH), "demo"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for marker in ("[单条抑制]", "[规则级抑制]", "[时间窗抑制]", "[撤销抑制]",
                       "[伪造请求]", "[表占用]"):
            self.assertIn(marker, proc.stdout)
        self.assertIn("上报 9 条、抑制 2 条", proc.stdout)
        self.assertIn("窗口内 5 条全部抑制", proc.stdout)
        self.assertIn("首次撤销=revoked", proc.stdout)

    def test_module_entrypoint_demo(self):
        proc = subprocess.run([sys.executable, "-m", "wazuh.alertfeedback", "demo"],
                              cwd=str(FRAMEWORK_DIR), capture_output=True, text=True,
                              timeout=60)
        self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")
        self.assertIn("误报反馈闭环", proc.stdout)

    def test_jsonl_bridge_with_rules_and_only_emitted_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            alerts_path = Path(tmp) / "alerts.jsonl"
            rules_path = Path(tmp) / "rules.json"
            reject_log = Path(tmp) / "rejections.jsonl"
            alerts_path.write_text("\n".join([
                json.dumps(make_alert("b1", "7777")),
                json.dumps(make_alert("b2", "8888")),
                "not-json-line",
            ]) + "\n", encoding="utf-8")
            rules_path.write_text(json.dumps([
                {"analyst_id": "ops", "kind": "rule", "rule_id": "7777"},
                {"analyst_id": "ops", "kind": "rule", "rule_id": "../bad"},
            ]), encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(CLI_PATH), "bridge",
                 "--input", str(alerts_path), "--rules", str(rules_path),
                 "--rejections-log", str(reject_log)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            envelopes = [json.loads(line) for line in proc.stdout.splitlines() if line]
            self.assertEqual(len(envelopes), 3)
            self.assertEqual(envelopes[0]["action"], "suppress")
            self.assertEqual(envelopes[1]["action"], "emit")
            self.assertEqual(envelopes[2]["action"], "error")
            self.assertTrue(reject_log.exists())
            rejection_rows = [json.loads(line)
                              for line in reject_log.read_text().splitlines()]
            self.assertTrue(any(row["code"] == "invalid_field" for row in rejection_rows))

            filtered = subprocess.run(
                [sys.executable, str(CLI_PATH), "bridge",
                 "--input", str(alerts_path), "--rules", str(rules_path),
                 "--only-emitted"],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(filtered.returncode, 0, filtered.stderr)
            filtered_lines = [line for line in filtered.stdout.splitlines() if line]
            self.assertIn("not-json-line", filtered_lines,
                          "过滤模式对无法解析的行应原样放行（fail-open）")
            emitted_alerts = []
            for line in filtered_lines:
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict) and "id" in parsed:
                    emitted_alerts.append(parsed)
            self.assertEqual(len(emitted_alerts), 1)
            self.assertEqual(emitted_alerts[0]["id"], "b2")


class TestMalformedAlertsFailOpen(unittest.TestCase):
    def test_garbage_alert_does_not_crash_pipeline(self):
        pipeline = AlertFeedbackPipeline()
        garbage = (None, 42, "string-alert", [], {"rule": "???"}, {"id": object()})
        for item in garbage:
            outcome = pipeline.handle_alert(item)  # type: ignore[arg-type]
            self.assertIn(outcome["action"], ("emit", "suppress"))
        stats = pipeline.gate.stats()["counters"]
        self.assertEqual(stats["decisions"], 6)
        self.assertGreaterEqual(stats["passed"], 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
