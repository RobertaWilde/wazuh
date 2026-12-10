"""Alert-pipeline adapter and command-line bridge.

``AlertFeedbackPipeline.handle_alert`` is the one call the alert pipeline makes
for every alert: it returns an envelope with ``action == "emit"`` or
``"suppress"``. The ``bridge`` subcommand exposes the same contract over
JSON-lines stdin/stdout, so the component can be wired into an existing Wazuh
deployment as a pipe filter (for example in front of alert indexing or as an
external integration command) without changing the analysis engine.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

try:  # imported as part of the wazuh.alertfeedback package
    from .gate import AlertFeedbackGate, Decision
    from .model import HmacAuthenticator
except ImportError:  # pragma: no cover - direct ``python pipeline.py`` execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from wazuh.alertfeedback.gate import AlertFeedbackGate, Decision
    from wazuh.alertfeedback.model import HmacAuthenticator


class AlertFeedbackPipeline:
    """Thin pipeline-facing wrapper around :class:`AlertFeedbackGate`."""

    def __init__(self, gate: AlertFeedbackGate | None = None, **gate_kwargs: Any):
        self.gate = gate or AlertFeedbackGate(**gate_kwargs)

    def handle_alert(self, alert: Mapping[str, Any]) -> dict[str, Any]:
        decision: Decision = self.gate.decide(alert)
        return {
            "action": decision.action,
            "suppressed": decision.suppressed,
            "decision": decision.to_dict(),
        }

    def feed(self, alerts: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
        return [self.handle_alert(alert) for alert in alerts]

    def counts(self) -> dict[str, int]:
        counters = self.gate.stats()["counters"]
        return {
            "evaluated": counters["decisions"],
            "emitted": counters["passed"],
            "suppressed": counters["suppressed"],
        }


def _alert(alert_id: str, rule_id: str, **extra: Any) -> dict[str, Any]:
    alert: dict[str, Any] = {
        "id": alert_id,
        "rule": {"id": rule_id, "description": f"rule {rule_id}"},
        "agent": {"id": "001", "name": "web-01"},
        "location": "/var/log/auth.log",
        "full_log": f"sample alert {alert_id}",
    }
    alert.update(extra)
    return alert


def run_demo() -> dict[str, Any]:
    """Scripted four-path scenario with a deterministic clock."""

    clock = {"now": 1_700_000_000.0}
    gate = AlertFeedbackGate(clock=lambda: clock["now"], max_entries=1000)
    pipeline = AlertFeedbackPipeline(gate)
    report: dict[str, Any] = {}

    # 1) 单条抑制：只压住指定告警实例（含重放），其余照常上报。
    single_alerts = [_alert(f"A{i}", "1001") for i in range(1, 11)]
    before = sum(1 for item in pipeline.feed(single_alerts) if item["action"] == "emit")
    submission = gate.submit({
        "analyst_id": "analyst-zhang",
        "kind": "single",
        "alert_id": "A4",
        "reason": "扫描器探测，已确认误报",
        "request_id": "demo-single-",
    })
    single_stream = single_alerts + [dict(single_alerts[3])]
    single_actions = [item["action"] for item in pipeline.feed(single_stream)]
    report["single"] = {
        "before_emitted": before,
        "stream_alerts": len(single_stream),
        "emitted": single_actions.count("emit"),
        "suppressed": single_actions.count("suppress"),
        "suppression_id": submission.suppression_id,
        "accepted": submission.accepted,
    }

    # 2) 规则级抑制：规则 2002 的全部告警被压，其它规则不受影响。
    rule_alerts = [_alert(f"R2-{i}", "2002") for i in range(4)]
    rule_alerts += [_alert(f"R1-{i}", "2001") for i in range(4)]
    rule_alerts += [_alert(f"R3-{i}", "2003") for i in range(4)]
    gate.submit({"analyst_id": "analyst-li", "kind": "rule", "rule_id": "2002",
                 "reason": "规则 2002 在基线版本上持续误报"})
    rule_actions = [item["action"] for item in pipeline.feed(rule_alerts)]
    rule_by_rule: dict[str, int] = {}
    for alert, action in zip(rule_alerts, rule_actions):
        rule_id = alert["rule"]["id"]
        rule_by_rule[f"{rule_id}:{action}"] = rule_by_rule.get(f"{rule_id}:{action}", 0) + 1
    report["rule"] = {
        "total": len(rule_alerts),
        "emitted": rule_actions.count("emit"),
        "suppressed": rule_actions.count("suppress"),
        "by_rule_action": rule_by_rule,
    }

    # 3) 时间窗抑制：窗口内同类签名全部压制，窗口结束后恢复。
    window_submission = gate.submit({
        "analyst_id": "analyst-wang",
        "kind": "window",
        "signature": "ssh-brute-force-class",
        "ttl_seconds": 3600,
        "reason": "变更窗口内的 SSH 扫描，1 小时后自动恢复",
    })
    in_window = [_alert(f"W-in-{i}", "2004", signature="ssh-brute-force-class")
                 for i in range(5)]
    window_actions_in = [item["action"] for item in pipeline.feed(in_window)]
    clock["now"] += 3601
    after_window = [_alert(f"W-out-{i}", "2004", signature="ssh-brute-force-class")
                    for i in range(3)]
    window_actions_out = [item["action"] for item in pipeline.feed(after_window)]
    report["window"] = {
        "window_in_suppressed": window_actions_in.count("suppress"),
        "window_in_emitted": window_actions_in.count("emit"),
        "after_expiry_emitted": window_actions_out.count("emit"),
        "after_expiry_suppressed": window_actions_out.count("suppress"),
        "suppression_id": window_submission.suppression_id,
    }

    # 4) 撤销抑制：撤销前为 0 上报，撤销后告警恢复；重复撤销幂等。
    revoke_submission = gate.submit({
        "analyst_id": "analyst-zhao", "kind": "rule", "rule_id": "3003",
        "reason": "误报已修复，撤销规则抑制",
    })
    revoke_alerts = [_alert(f"V-{i}", "3003") for i in range(4)]
    before_revoke = [item["action"] for item in pipeline.feed(revoke_alerts)]
    first_revoke = gate.revoke(revoke_submission.suppression_id, analyst_id="analyst-zhao")
    duplicate_revoke = gate.revoke(revoke_submission.suppression_id,
                                   analyst_id="analyst-zhao")
    after_revoke = [item["action"] for item in pipeline.feed(revoke_alerts)]
    unknown_revoke = gate.revoke("sup_does_not_exist")
    report["revoke"] = {
        "before_revoke_suppressed": before_revoke.count("suppress"),
        "first_revoke_status": first_revoke.status,
        "duplicate_revoke_status": duplicate_revoke.status,
        "unknown_revoke_status": unknown_revoke.status,
        "after_revoke_emitted": after_revoke.count("emit"),
        "after_revoke_suppressed": after_revoke.count("suppress"),
    }

    # 伪造请求与坏输入：不崩溃，拒绝可观测。
    forged_results = [
        gate.submit(None),
        gate.submit({"kind": "drop_everything", "analyst_id": "attacker"}),
        gate.submit({"kind": "rule", "rule_id": "../etc/passwd",
                     "analyst_id": "attacker"}),
        gate.submit({"kind": "window", "signature": "x", "ttl_seconds": -1}),
        gate.submit({"kind": "single"}),
    ]
    report["forged"] = {
        "results": [result.code for result in forged_results],
        "rejection_total": gate.stats()["counters"]["rejected_total"],
        "recent_rejections": [item["code"] for item in gate.recent_rejections(10)],
    }
    report["stats"] = gate.stats()
    return report


def print_demo_report(report: Mapping[str, Any]) -> None:
    print("== 误报反馈闭环：四条路径告警量 ==")
    single = report["single"]
    print(f"[单条抑制] 抑制前 10 条全部上报；提交 A4 抑制后，11 条流中 "
          f"上报 {single['emitted']} 条、抑制 {single['suppressed']} 条"
          f"（A4 与其重放共 2 条）")
    rule = report["rule"]
    print(f"[规则级抑制] 12 条告警中上报 {rule['emitted']} 条、抑制 "
          f"{rule['suppressed']} 条；分布 {rule['by_rule_action']}")
    window = report["window"]
    print(f"[时间窗抑制] 窗口内 5 条全部抑制（suppressed={window['window_in_suppressed']}）；"
          f"3601 秒后 3 条全部恢复上报（emitted={window['after_expiry_emitted']}）")
    revoke = report["revoke"]
    print(f"[撤销抑制] 撤销前抑制 {revoke['before_revoke_suppressed']} 条；"
          f"首次撤销={revoke['first_revoke_status']}，重复撤销="
          f"{revoke['duplicate_revoke_status']}，未知撤销="
          f"{revoke['unknown_revoke_status']}；撤销后上报 "
          f"{revoke['after_revoke_emitted']} 条")
    forged = report["forged"]
    print(f"[伪造请求] 5 个非法请求全部拒绝：{forged['results']}；"
          f"累计可观测拒绝 {forged['rejection_total']} 次，"
          f"最近拒绝码 {forged['recent_rejections']}")
    stats = report["stats"]
    print(f"[表占用] size={stats['table_size']}/{stats['max_entries']} "
          f"by_kind={stats['active_by_kind']}")


def _load_rules(path: str | None) -> list[dict[str, Any]]:
    if not path:
        return []
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, Mapping):
        data = data.get("suppressions", [])
    if not isinstance(data, list):
        raise ValueError("规则文件必须是反馈请求数组，或包含 suppressions 数组的对象")
    return [item for item in data if isinstance(item, Mapping)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wazuh.alertfeedback",
        description="误报反馈闭环组件：演示与 JSONL 告警桥接")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="运行四条抑制路径的确定性演示并打印告警量")

    bridge = sub.add_parser("bridge", help="从 JSONL 读取告警，逐行输出判定信封")
    bridge.add_argument("--input", help="告警 JSONL 文件；缺省读 stdin")
    bridge.add_argument("--rules", help="启动时预载的反馈请求 JSON 数组文件")
    bridge.add_argument("--max-entries", type=int, default=10_000)
    bridge.add_argument("--eviction", choices=["lru", "reject"], default="lru")
    bridge.add_argument("--hmac-secret", help="设置后要求请求带合法 HMAC auth_token")
    bridge.add_argument("--only-emitted", action="store_true",
                        help="过滤模式：只输出放行的告警原文")
    bridge.add_argument("--rejections-log", help="把拒绝记录追加为 JSONL")

    args = parser.parse_args(argv)

    if args.command == "demo":
        print_demo_report(run_demo())
        return 0

    rejection_handle = (open(args.rejections_log, "a", encoding="utf-8")
                        if args.rejections_log else None)

    def sink(record: Any) -> None:
        if rejection_handle is not None:
            rejection_handle.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
            rejection_handle.flush()

    gate = AlertFeedbackGate(
        max_entries=args.max_entries,
        eviction_policy=args.eviction,
        authenticator=HmacAuthenticator(args.hmac_secret)
        if args.hmac_secret else None,
        audit_sink=sink if args.rejections_log else None)
    pipeline = AlertFeedbackPipeline(gate)

    load_failures = 0
    for request in _load_rules(args.rules):
        result = gate.submit(request)
        if not result.accepted:
            load_failures += 1
            print(f"[rules] 预载抑制被拒绝 code={result.code}", file=sys.stderr)
    if load_failures:
        print(f"[rules] {load_failures} 条规则未通过校验", file=sys.stderr)

    input_stream = open(args.input, "r", encoding="utf-8") if args.input else sys.stdin
    output_stream = sys.stdout
    malformed = 0
    try:
        for line_number, raw_line in enumerate(input_stream, 1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError as error:
                malformed += 1
                if args.only_emitted:
                    # Filter mode fails open: a line we cannot parse is passed
                    # through unchanged so the alert pipeline never loses data.
                    print(line, file=output_stream)
                    continue
                envelope = {"action": "error", "suppressed": False,
                            "error": f"第 {line_number} 行不是合法 JSON：{error.msg}"}
                print(json.dumps(envelope, ensure_ascii=False), file=output_stream)
                continue
            if args.only_emitted:
                outcome = pipeline.handle_alert(alert)
                if outcome["action"] == "emit":
                    print(json.dumps(alert, ensure_ascii=False), file=output_stream)
            else:
                outcome = pipeline.handle_alert(alert)
                print(json.dumps(outcome, ensure_ascii=False), file=output_stream)
    finally:
        if args.input:
            input_stream.close()
        if rejection_handle is not None:
            rejection_handle.close()
    if malformed:
        print(f"[bridge] malformed lines: {malformed}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
