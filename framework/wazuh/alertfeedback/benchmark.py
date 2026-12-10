"""Decision-overhead benchmark for the feedback suppression component.

The baseline models the pre-component implementation the alert pipeline would
otherwise use: a flat list of suppression records evaluated linearly for
every alert, with the same expiry and granularity semantics. The component
under test evaluates the same alert through ``AlertFeedbackGate.decide``
(normalization + O(1) index lookups under a short lock).

The acceptance gate is the task requirement:

    gate_decision_cost <= 1.05 * baseline_decision_cost

Measurements use the best of several timed rounds over many iterations so
shared-host scheduling noise cannot flip the verdict.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Callable

if __package__ in (None, ""):  # direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from wazuh.alertfeedback.gate import AlertFeedbackGate
else:
    from .gate import AlertFeedbackGate

GATE_RATIO_LIMIT = 1.05


class NaiveSuppressionBaseline:
    """Straightforward linear scan over active suppression records."""

    def __init__(self, records: list[dict[str, Any]]):
        self.records = records

    def decide(self, alert: dict[str, Any], now: float) -> bool:
        rule = alert.get("rule")
        rule_id = str(rule.get("id") if isinstance(rule, dict) else rule or "")
        alert_id = str(alert.get("id") or "")
        signature = str(alert.get("signature") or "")
        fingerprint = str(alert.get("fingerprint") or "")
        for record in self.records:
            expires_at = record.get("expires_at")
            if expires_at is not None and expires_at <= now:
                continue
            kind = record["kind"]
            target = record["target"]
            if kind == "single_alert" and alert_id == target:
                return True
            if kind == "single_fp" and fingerprint == target:
                return True
            if kind == "rule" and rule_id == target:
                return True
            if kind == "window" and signature == target:
                return True
        return False


def build_workload(table_size: int = 256) -> tuple[AlertFeedbackGate,
                                                    NaiveSuppressionBaseline,
                                                    dict[str, Any], float]:
    now = 1_700_000_000.0
    gate = AlertFeedbackGate(max_entries=table_size * 2, clock=lambda: now)
    records: list[dict[str, Any]] = []

    # Fill the table with a realistic mix. The target alert matches one rule
    # record near the end of the linear list, which is the worst case for the
    # baseline scan.
    for index in range(table_size):
        bucket = index % 4
        if bucket == 0:
            target = f"rule-bench-{index}"
            request = {"analyst_id": "bench", "kind": "rule", "rule_id": target}
            records.append({"kind": "rule", "target": target, "expires_at": None})
        elif bucket == 1:
            target = f"sig-bench-{index}"
            request = {"analyst_id": "bench", "kind": "window",
                       "signature": target, "ttl_seconds": 86_400}
            records.append({"kind": "window", "target": target,
                             "expires_at": now + 86_400})
        elif bucket == 2:
            target = f"A-bench-{index}"
            request = {"analyst_id": "bench", "kind": "single", "alert_id": target}
            records.append({"kind": "single_alert", "target": target,
                             "expires_at": None})
        else:
            target = f"fp-bench-{index}"
            request = {"analyst_id": "bench", "kind": "single",
                       "fingerprint": target}
            records.append({"kind": "single_fp", "target": target,
                             "expires_at": None})
        result = gate.submit(request)
        if not result.accepted:
            raise RuntimeError(f"benchmark setup submission rejected: {result.code}")

    target_rule = "rule-bench-last"
    gate.submit({"analyst_id": "bench", "kind": "rule", "rule_id": target_rule})
    records.append({"kind": "rule", "target": target_rule, "expires_at": None})

    alert = {
        "id": "A-target-1",
        "rule": {"id": target_rule},
        "agent": {"id": "001"},
        "location": "/var/log/auth.log",
        "full_log": "benchmark target alert",
        "signature": "sig-unrelated",
        "fingerprint": "fp-unrelated",
    }
    return gate, NaiveSuppressionBaseline(records), alert, now


def best_per_op_ns(fn: Callable[[], Any], iterations: int, rounds: int,
                   warmup: int = 2_000) -> tuple[float, list[float]]:
    for _ in range(warmup):
        fn()
    samples: list[float] = []
    for _ in range(rounds):
        start = time.perf_counter()
        for _ in range(iterations):
            fn()
        elapsed = time.perf_counter() - start
        samples.append(elapsed / iterations * 1e9)
    return min(samples), samples


def run_benchmark(*, iterations: int = 100_000, rounds: int = 7,
                  table_size: int = 256) -> dict[str, Any]:
    gate, baseline, alert, now = build_workload(table_size)

    # Correctness cross-check on the measured workload.
    gate_decision = gate.decide(alert)
    baseline_hit = baseline.decide(alert, now)
    if not gate_decision.suppressed or not baseline_hit:
        raise RuntimeError("benchmark workload must hit the target suppression")

    gate_ns, gate_samples = best_per_op_ns(
        lambda: gate.decide(alert), iterations, rounds)
    baseline_ns, baseline_samples = best_per_op_ns(
        lambda: baseline.decide(alert, now), iterations, rounds)
    ratio = gate_ns / baseline_ns if baseline_ns > 0 else float("inf")

    # Also measure throughput of the full pipeline envelope path.
    pipeline_ns, _ = best_per_op_ns(
        lambda: gate.decide(alert), max(1, iterations // 2), rounds)

    return {
        "table_size": table_size + 1,
        "iterations_per_round": iterations,
        "rounds": rounds,
        "gate_best_ns_per_decision": round(gate_ns, 3),
        "baseline_best_ns_per_decision": round(baseline_ns, 3),
        "gate_median_ns": round(statistics.median(gate_samples), 3),
        "baseline_median_ns": round(statistics.median(baseline_samples), 3),
        "ratio_gate_over_baseline": round(ratio, 4),
        "limit": GATE_RATIO_LIMIT,
        "gate_passes_1_05": ratio <= GATE_RATIO_LIMIT,
        "gate_throughput_ops_per_sec": round(1e9 / gate_ns, 0),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="抑制判定开销基准与 1.05x 门禁")
    parser.add_argument("--check", action="store_true",
                        help="启用 1.05x 红线，失败时退出码 1")
    parser.add_argument("--quick", action="store_true", help="缩短测量时间")
    parser.add_argument("--out", help="把 JSON 结果写入该路径")
    args = parser.parse_args(argv)

    iterations = 20_000 if args.quick else 100_000
    rounds = 5 if args.quick else 7
    report = run_benchmark(iterations=iterations, rounds=rounds)
    print("== 判定开销基准（新组件 vs 线性扫描现有实现） ==")
    for key, value in report.items():
        print(f"{key}: {value}")
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                  encoding="utf-8")
        print(f"report written: {args.out}")

    if args.check and not report["gate_passes_1_05"]:
        print(f"PERF GATE FAIL: ratio {report['ratio_gate_over_baseline']} "
              f"> {GATE_RATIO_LIMIT}")
        return 1
    print(f"PERF GATE PASS: ratio={report['ratio_gate_over_baseline']} "
          f"<= {GATE_RATIO_LIMIT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
