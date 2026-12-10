# 误报反馈闭环组件 — 验收对照（UID 76690 / wazuh）

交付物：`framework/wazuh/alertfeedback/`（纯 Python 标准库，零第三方依赖），验收测试 `framework/wazuh/alertfeedback/tests/test_alert_feedback.py`（27 个用例，`python3` 直接运行，也可被 pytest/unittest 收集）。

复现命令（仓库根目录）：

```bash
python3 framework/wazuh/alertfeedback/tests/test_alert_feedback.py
bash framework/wazuh/alertfeedback/run_checks.sh
python3 framework/wazuh/alertfeedback/benchmark.py --check --out artifacts/verify/alert-feedback/benchmark.json
python3 framework/wazuh/alertfeedback/stress.py --analysts 100 --operations 50 --rounds 3 --out artifacts/verify/alert-feedback/stress.json
python3 framework/wazuh/alertfeedback/pipeline.py demo
python3 framework/examples/alert_feedback_pipeline.py
```

本机环境：Ubuntu 26.04 WSL，`/usr/bin/python3` 3.14.4；验证期间同机有其它任务的编译/测试负载。

## 需求逐条对照

| 题目要求 | 实现位置 | 验收断言 | 实测结果 |
| --- | --- | --- | --- |
| 单条抑制路径告警量符合预期 | `model.py` `single_alert_key/single_fingerprint_key`；`gate.py` `submit` | `TestSingleSuppressionPath.test_single_alert_id_suppresses_only_target_and_replays`（test_alert_feedback.py:81）；`test_single_fingerprint...`（:108） | 10 条基线全上报；抑制 A4 后 11 条流（含 A4 重放）抑制 2、上报 9；同指纹 2 条全抑制、异指纹放行 |
| 规则级抑制路径告警量符合预期 | `model.py` `rule_key`；`table.py` 键索引 | `TestRuleSuppressionPath.test_rule_suppression_volume_by_rule`（:123）；幂等用例（:149） | 12 条跨 3 条规则、跨 agent/location：规则 2002 的 4 条全抑制，其余 8 条全上报；同 request_id 重复提交只留 1 条 |
| 时间窗抑制路径告警量符合预期 | `model.py` `resolve_window_ttl`；`table.py` 过期回收 | `TestTimeWindowSuppressionPath`（:165、:196） | 窗口内 20 条全抑制；`t=expires_at` 边界放行（左闭右开）；过期后 5 条全上报，表条目回收为 0；显式 `expires_at` 同样成立 |
| 撤销抑制路径告警量符合预期 | `gate.py` `revoke`（:242）；`table.py` `remove/remove_by_key` | `TestRevokePath.test_revoke_restores_volume_and_duplicate_revoke_is_idempotent`（:212）等 3 个用例 | 撤销前 6 条全抑制；首次撤销 `revoked`；同一 ID 重复撤销、未知 ID 撤销、空/非法 ID 均返回 `not_found/invalid` 不抛异常；撤销后 6 条全上报；计数 `revoked=1, revoke_missing=3` |
| 伪造抑制请求不崩溃且拒绝可观测 | `model.py:parse_submission` 严格校验；`gate.py:submit` 边界兜底；`table.py:record_rejection` | `TestForgedRequestsRejectedAndObservable`（:259–364），含 24 种畸形载荷、日志断言、审计 sink、HMAC 伪造令牌、拒绝环有界 | 24/24 拒绝且无异常；拒绝码覆盖 `invalid_kind/invalid_field/missing_target/out_of_range/invalid_request/forged_credential`；每次拒绝进入有界环（上限 2000）、计数器与 `wazuh.alertfeedback` WARNING 日志；3000 次伪造后计数精确为 3000、环内恰好 2000；HMAC 无令牌/错令牌返回 `forged_credential`，合法令牌接受 |
| 重复撤销 | 同上 `revoke` 幂等返回 | `test_revoke_restores...`（:212）、`test_revoke_with_bad_arguments...`（:251） | 连续重复撤销与并发重复撤销（压力脚本 action 3）均无异常，结果结构稳定 |
| 并发提交无数据竞争（100 分析师） | `table.py` 单把 RLock 保护表/索引/计数器；`gate.py` 无锁外共享可变状态 | `TestConcurrency.test_100_analysts_mixed_operations_no_race`（:435）；`test_concurrent_duplicate_submissions_create_one_entry`（:528）；`stress.py` | 套件内 100 线程 × 25 混合操作（提交/重复提交/伪造/双撤销/命中热规则判定/未知撤销）+ 2ms 采样器盯上限：`errors=[]`、`cap_violations=[]`、`debug_invariants()` 通过、计数守恒；60 线程同 request_id 并发只产生 1 条抑制且 ID 一致。`stress.py` 100×50×3 轮：每轮 error_count=0、cap_violations=0、invariant_ok=true，833 次并发判定全部命中热规则，单轮约 0.3–0.5 秒 |
| 抑制表占用硬上限 | `table.py` `max_entries` 夹紧与 LRU/reject；`model.py` `ABSOLUTE_MAX_ENTRIES=200000` | `TestHardCap`（:366–430） | cap=32 提交 200 条：表恒为 32，`evicted=168`，最新规则命中、最旧规则已淘汰；reject 策略 cap=4 第 5 条 `table_full`，撤销后可补；5 条过期窗口在新提交时全部回收；`max_entries=10**12` 被夹紧到 200000，`max_entries=0` 抛 `ValueError` |
| 判定开销 ≤ 现有实现 1.05 倍 | `benchmark.py` 线性扫描基线（同语义、257 条记录）对比 `gate.decide`；多轮最佳值 | `TestPerformanceOverheadGate.test_decision_cost_within_1_05x_baseline`（:562）、`test_benchmark_cli_check_passes`（:572） | 10 轮整套重复运行全绿；测试内比值约 0.19–0.22（gate 2.0–4.1µs vs baseline 10–19µs）；完整基准 `benchmark.json`：ratio=0.2671（gate 4857ns vs baseline 18186ns，共享机高负载），`PERF GATE PASS ratio<=1.05`；`run_checks.sh` 中 `--quick` 比值 0.213 |
| 可被告警流程直接调用 | `pipeline.py:AlertFeedbackPipeline.handle_alert`；`pipeline.py bridge` JSONL CLI；`__main__.py`；仓库示例 `framework/examples/alert_feedback_pipeline.py` | `TestPipelineBridgeAndCLI`（test_alert_feedback.py:581–664）；`TestMalformedAlertsFailOpen`（test_alert_feedback.py:666）；示例脚本 `artifacts/verify/alert-feedback/example.log` | 进程内信封 `action=emit/suppress` 正确；`pipeline.py demo` 输出四条路径计数；`python3 -m wazuh.alertfeedback demo` 退出 0；JSONL 桥预载规则、逐行判定、坏行 error 信封、`--only-emitted` 过滤+坏行原样放行、拒绝 JSONL 落盘均有子进程断言；6 种垃圾告警输入不崩溃且 fail-open；示例脚本对 3 条 Wazuh 形状告警输出 suppress/emit/suppress（计数 2 抑 1 放），撤销后恢复 emit |

## 稳定性与验证记录

- `unittest.log`：最终代码完整 verbose 运行，`Ran 27 tests ... OK`，退出码 0。
- 同一套件连续 10 次独立运行：10/10 退出码 0、`OK`（循环记录见执行过程）。
- `run_checks.log`：一键脚本四段（27 用例 / 性能门 / 100 分析师压力 / demo）全部通过，总耗时约 6 秒。
- `stress.log` / `stress.json`：100 分析师 × 50 操作 × 3 轮的完整 JSON 报告与运行输出。
- `benchmark.log` / `benchmark.json`：完整 100k×7 基准与 1.05 门禁结果。
- `demo.log`：四路径演示的实际输出。
- `example.log`：`framework/examples/alert_feedback_pipeline.py` 的真实运行输出。

## 接入方式（给告警流程）

1. 进程内：告警处理代码 `from wazuh.alertfeedback import AlertFeedbackPipeline`，每条告警调用 `pipeline.handle_alert(alert)`，`action == "suppress"` 时跳过索引/通知；分析师反馈经 Wazuh API 的 RBAC 校验后调用 `gate.submit(...)`，撤销调用 `gate.revoke(...)`。
2. 进程边界：用 `framework/wazuh/alertfeedback/pipeline.py bridge` 作为 JSONL 过滤桥，挂在分析引擎输出与索引之间，或作为外部集成命令；抑制规则可用 `--rules` JSON 数组预载，拒绝记录用 `--rejections-log` 落 JSONL。
3. 跨不可信边界：构造 `AlertFeedbackGate(authenticator=HmacAuthenticator(secret))` 或 CLI `--hmac-secret`，请求需带规范化 HMAC `auth_token`。

组件为进程内状态、仅用标准库；多副本部署时把反馈持久化到管理面存储并在启动/变更时加载即可，核心判定与并发安全不依赖外部服务。
