"""Concurrency stress harness: 100 analysts operating one gate at once.

Each analyst mixes unique submissions, idempotent duplicate submissions,
forged requests, revocations and alert decisions. A sampler thread watches
the hard cap throughout. The process exits non-zero on any swallowed error,
cap violation or index invariant break.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from wazuh.alertfeedback.gate import AlertFeedbackGate
else:
    from .gate import AlertFeedbackGate


def run_stress(*, analysts: int = 100, operations: int = 40,
               max_entries: int = 2_000, rounds: int = 1) -> dict[str, Any]:
    overall: dict[str, Any] = {}
    for round_index in range(1, rounds + 1):
        gate = AlertFeedbackGate(max_entries=max_entries)
        errors: list[str] = []
        errors_lock = threading.Lock()
        cap_violations: list[int] = []
        stop_sampler = threading.Event()
        barrier = threading.Barrier(analysts)
        accepted_ids: list[str] = []
        ids_lock = threading.Lock()
        start = time.perf_counter()
        hot = gate.submit({"analyst_id": "stress-seed", "kind": "rule",
                           "rule_id": "stress-hot-rule"})
        if not hot.accepted:
            raise RuntimeError("hot rule setup rejected")

        def sample_cap() -> None:
            while not stop_sampler.wait(0.005):
                size = gate.stats()["table_size"]
                if size > max_entries:
                    cap_violations.append(size)

        sampler = threading.Thread(target=sample_cap, daemon=True)
        sampler.start()

        def analyst(analyst_index: int) -> None:
            try:
                barrier.wait()
                for operation_index in range(operations):
                    action = (analyst_index + operation_index) % 6
                    if action == 0:
                        result = gate.submit({
                            "analyst_id": f"analyst-{analyst_index}",
                            "kind": "rule",
                            "rule_id": f"stress-rule-{round_index}-{analyst_index}-{operation_index}",
                            "reason": "stress unique",
                        })
                        if result.accepted and result.suppression_id:
                            with ids_lock:
                                accepted_ids.append(result.suppression_id)
                    elif action == 1:
                        result = gate.submit({
                            "analyst_id": f"analyst-{analyst_index}",
                            "kind": "rule",
                            "rule_id": "stress-shared-rule",
                            "request_id": "shared-request-0001",
                        })
                        if not result.accepted:
                            raise RuntimeError(f"shared submit rejected: {result.code}")
                    elif action == 2:
                        gate.submit({"kind": "rule", "rule_id": "../forged",
                                      "analyst_id": f"analyst-{analyst_index}"})
                        gate.submit({"kind": "window", "signature": "s",
                                      "ttl_seconds": -9, "analyst_id": "x"})
                    elif action == 3:
                        with ids_lock:
                            candidate = accepted_ids[-1] if accepted_ids else None
                        if candidate:
                            gate.revoke(candidate, analyst_id=f"analyst-{analyst_index}")
                            gate.revoke(candidate, analyst_id=f"analyst-{analyst_index}")
                    elif action == 4:
                        # Hit a always-active rule so the read path updates
                        # hit counters / last_used under lock while writers run.
                        gate.decide({"id": f"stress-hot-{analyst_index}-{operation_index}",
                                     "rule": {"id": "stress-hot-rule"}})
                    else:
                        gate.revoke("sup-does-not-exist-stress")
            except Exception as error:  # noqa: BLE001 - recorded for the report
                with errors_lock:
                    errors.append(f"analyst-{analyst_index}: {type(error).__name__}: {error}")

        threads = [threading.Thread(target=analyst, args=(index,),
                                    name=f"analyst-{index}")
                   for index in range(analysts)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            if thread.is_alive():
                with errors_lock:
                    errors.append(f"{thread.name} did not finish in 60s")

        stop_sampler.set()
        sampler.join(timeout=5)
        elapsed = time.perf_counter() - start

        invariant_error = None
        try:
            gate.debug_invariants()
        except AssertionError as error:
            invariant_error = str(error)

        stats = gate.stats()
        report = {
            "round": round_index,
            "analysts": analysts,
            "operations_per_analyst": operations,
            "elapsed_seconds": round(elapsed, 3),
            "table_size": stats["table_size"],
            "cap": max_entries,
            "cap_violations": len(cap_violations),
            "errors": errors[:20],
            "error_count": len(errors),
            "invariant_ok": invariant_error is None,
            "invariant_error": invariant_error,
            "counters": stats["counters"],
            "rejections_buffered": stats["rejections_buffered"],
        }
        overall[f"round_{round_index}"] = report
        if errors or cap_violations or invariant_error:
            overall["ok"] = False
            return overall
    overall["ok"] = True
    return overall


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="100 分析师并发压力测试")
    parser.add_argument("--analysts", type=int, default=100)
    parser.add_argument("--operations", type=int, default=40)
    parser.add_argument("--max-entries", type=int, default=2_000)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--out", help="把 JSON 报告写入该路径")
    args = parser.parse_args(argv)

    report = run_stress(analysts=args.analysts, operations=args.operations,
                        max_entries=args.max_entries, rounds=args.rounds)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                  encoding="utf-8")
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
