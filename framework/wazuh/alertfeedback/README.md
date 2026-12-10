# 误报反馈闭环组件（alertfeedback）

面向 Wazuh 告警流程的误报反馈闭环：分析师把“某条/某类告警是误报”的结论提交给组件，组件在校验后生成抑制规则；告警管线对每条告警做一次 O(1) 判定，命中即丢弃；撤销后告警立即恢复。所有非法/伪造请求、重复撤销、并发提交和表容量都有确定行为与可观测记录。

纯 Python 标准库实现，无第三方依赖，Python 3.10+（本机用 `/usr/bin/python3` 3.14 验证）。包路径 `wazuh.alertfeedback`，随 `framework/setup.py` 的 `find_namespace_packages` 自动打包，不需要改构建配置。

## 快速验证

所有命令都在仓库根目录执行，单条命令数秒到十几秒：

```bash
# 27 个验收用例（四种路径计数、伪造拒绝、重复撤销、100 线程并发、硬上限、1.05x 性能门、CLI）
python3 framework/wazuh/alertfeedback/tests/test_alert_feedback.py

# 四条路径的确定性演示，直接打印各路径告警量
python3 framework/wazuh/alertfeedback/pipeline.py demo

# 仓库 examples 下的接入示例：Wazuh 形状告警 + 反馈/判定/撤销全流程
python3 framework/examples/alert_feedback_pipeline.py

# 性能基准 + 1.05 倍红线门禁（退出码 0 表示通过）
python3 framework/wazuh/alertfeedback/benchmark.py --check --quick

# 100 个分析师并发压力（零异常、零上限突破、索引不变量成立）
python3 framework/wazuh/alertfeedback/stress.py --analysts 100 --operations 50

# 一键跑全部检查
bash framework/wazuh/alertfeedback/run_checks.sh
```

也可以用 unittest 标准入口：

```bash
cd framework
python3 -m unittest wazuh.alertfeedback.tests.test_alert_feedback -v
python3 -m wazuh.alertfeedback demo
```

## 四种抑制路径的告警量语义

判定键带命名空间，三类抑制共用一张索引但互不串扰。告警侧候选键按优先级为：`single:alert:<id>`、`single:fp:<指纹>`、`rule:<rule.id>`、`window:sig:<签名>`（无显式签名时用告警内容 SHA-256 指纹）。

| 路径 | 提交请求关键字段 | 命中范围 | 验收断言（测试） | 实测数量 |
| --- | --- | --- | --- | --- |
| 单条抑制 | `kind="single"` + `alert_id` 或 `fingerprint` | 精确告警实例（含重放）或同内容指纹 | `TestSingleSuppressionPath` | 10 条基线全上报；抑制 A4 后 11 条流（含 A4 重放）抑制 2、上报 9 |
| 规则级抑制 | `kind="rule"` + `rule_id` | 该规则全部告警，跨 agent/location | `TestRuleSuppressionPath` | 12 条（规则 2002/2001/2003 各 4）：抑制 4、上报 8 |
| 时间窗抑制 | `kind="window"` + `signature` + `ttl_seconds`/`expires_at` | 窗口 `[created, expires_at)` 内同签名告警 | `TestTimeWindowSuppressionPath` | 窗口内 20 条全抑制；边界 `t==expires_at` 放行；过期后 5 条全上报，条目自动回收 |
| 撤销抑制 | `gate.revoke(suppression_id)` 或 `revoke(kind, match_key)` | 删除抑制，判定恢复 | `TestRevokePath` | 撤销前 6 条全抑制；首次撤销 `revoked`；重复/未知撤销均 `not_found` 且不抛异常；撤销后 6 条全上报 |

时间窗边界按左闭右开处理：`expires_at <= now` 即视为过期。TTL 限制在 `[1, 2592000]` 秒（30 天），伪造的超大/负数/非数值 TTL 一律拒绝。

## 告警流程直接调用

进程内调用（Wazuh API/RBAC 之后的反馈接口、或告警处理 Python 进程）：

```python
from wazuh.alertfeedback import AlertFeedbackGate, AlertFeedbackPipeline

gate = AlertFeedbackGate(max_entries=10_000)          # 硬上限，构造时再夹紧到 200_000
pipeline = AlertFeedbackPipeline(gate)

# 分析师在面板上确认误报（请求体来自已通过 RBAC 的 API 层）
result = gate.submit({
    "analyst_id": "alice",
    "kind": "window",                  # single | rule | window（也接受中文别名）
    "signature": "ssh-brute-force-class",
    "ttl_seconds": 3600,
    "reason": "变更窗口内扫描，1 小时后自动恢复",
    "request_id": "ticket-12345",      # 可选；相同 request_id 重试返回同一条抑制
})
if not result.accepted:
    # result.code 是稳定拒绝码：invalid_kind/invalid_field/missing_target/
    # out_of_range/forged_credential/table_full/internal_error
    ...

# 告警管线每条告警调用一次；Wazuh 告警 JSON 的 rule.id / id / agent / location /
# full_log 字段被直接识别
envelope = pipeline.handle_alert(wazuh_alert_json)
if envelope["action"] == "suppress":
    continue                            # 不写索引、不通知

# 误报修复或窗口到期后撤销；重复撤销幂等
gate.revoke(result.suppression_id, analyst_id="alice")
```

进程边界接入（把组件当作告警输出前的 JSONL 过滤桥，可挂在分析引擎输出、integrator 或任何管道上）：

```bash
# 用维护好的抑制请求数组预载，逐行读告警 JSON，输出判定信封
cat alerts.jsonl | python3 framework/wazuh/alertfeedback/pipeline.py bridge \
    --rules suppressions.json --rejections-log rejections.jsonl

# 过滤模式：只输出放行的告警原文，被抑制的行丢弃；坏 JSON 行原样放行（fail-open）
python3 framework/wazuh/alertfeedback/pipeline.py bridge \
    --input alerts.jsonl --rules suppressions.json --only-emitted > emitted.jsonl

# 跨不可信边界时启用 HMAC 令牌（令牌 = HMAC-SHA256(secret, 去掉 auth_token 的规范化请求)）
python3 framework/wazuh/alertfeedback/pipeline.py bridge --hmac-secret "$SECRET" ...
```

Wazuh 5.x 引擎的 `src/engine/ruleset/outputs/file-output-integrations.yml` 把事件输出为文件 sink（`wazuh-events-v5`），该 JSONL 事件流可以直接作为桥的输入：`tail -F <引擎事件文件> | python3 .../pipeline.py bridge --rules suppressions.json`，桥输出的判定信封供下游决定是否索引/通知；`--only-emitted` 模式则直接输出放行的原始告警，可作为索引前的过滤管道。

`suppressions.json` 是反馈请求对象数组，例如 `[{"analyst_id":"ops","kind":"rule","rule_id":"5710"}]`；其中非法条目会被拒绝并写到 stderr/拒绝日志，不影响其它条目。

## 抗伪造、幂等与并发

- 输入校验在 `model.py:parse_submission`：类型、枚举（含中文别名）、必填目标、键字符集与长度、TTL 范围、控制字符/日志注入、NaN/Inf、布尔冒充数值等；所有非法输入返回结构化 `SubmissionResult(accepted=False, code=...)`，`submit`/`revoke`/`decide` 外层还有兜底异常边界，任何畸形输入都不会抛出到告警流程。
- 可选 `HmacAuthenticator` 校验请求令牌，`hmac.compare_digest` 防时序比较；无令牌/错令牌返回 `forged_credential`，不建表项。Wazuh API 场景下由现有 RBAC 承担分析师身份认证，HMAC 用于队列/webhook/CLI 等边界。
- 拒绝三重可观测：返回码与消息、`gate.recent_rejections()` 有界环形记录（默认保留 2000 条）、`wazuh.alertfeedback` logger 的 WARNING；可选 `audit_sink` 回调（如写 JSONL），sink 异常被隔离。计数器 `gate.stats()["counters"]` 按拒绝码细分。
- 重复撤销返回 `RevokeResult(status="not_found")`，不抛异常；相同 `request_id` 的重复/并发提交收敛到同一条抑制（ID 由 request_id 确定性派生）。
- 共享状态由 `table.py` 中单把可重入锁保护，索引与表在同一临界区更新；`SuppressionTable.debug_invariants()` 可校验索引一致性。100 线程 × 25 混合操作的用例与 `stress.py`（100 × 50 × 3 轮）均零异常、零上限突破、不变量成立。

## 硬上限与内存边界

- `max_entries` 默认 10000，构造时夹紧到绝对上限 `ABSOLUTE_MAX_ENTRIES = 200000`；`max_entries < 1` 直接 `ValueError`（受信构造参数）。
- 默认 `eviction_policy="lru"`：满表时先回收过期窗口条目，再淘汰 `last_used` 最旧的条目并累计 `evicted`；策略为 `reject` 时新请求得到 `table_full` 拒绝并可在撤销后重试。
- 每个键/字符串都有长度上限，审计环与事件环为 `deque(maxlen=...)`，request_id 索引为有界 LRU；伪造流量不会让组件内存无界增长。任何时刻 `len(table) <= max_entries`。

## 判定开销（≤ 1.05× 现有实现）

基准 `benchmark.py` 用 257 条混合抑制记录构造“现有实现”——扁平记录列表对每条告警线性求值（含过期判断与四类字段比较）；组件走 `decide` 的规范化 + 哈希/字典 O(1) 索引。测量取多轮最佳每操作耗时（warmup + 5/7 轮），门禁断言 `gate_ns / baseline_ns <= 1.05`。

本机实测（共享机器、其它构建任务并行时）：

- 快速门禁（30k×5，测试内断言）：gate ≈ 2.0–4.1 µs/判定，baseline ≈ 10–19 µs，比值 ≈ 0.20–0.22。
- 完整基准（100k×7，`artifacts/verify/alert-feedback/benchmark.json`）：比值 0.2671，`PERF GATE PASS`。

即新判定路径比线性基线快约 4–5 倍，远低于 1.05× 红线；测试 `TestPerformanceOverheadGate` 把该门槛固化为断言，并另跑 `benchmark.py --check --quick` 子进程验证退出码。

## 文件结构

- `model.py`：类型/常量、请求校验、键派生、告警指纹、HMAC 认证。
- `table.py`：`SuppressionTable` 线程安全硬上限存储、三类索引、LRU/reject、有界审计环与计数器。
- `gate.py`：`AlertFeedbackGate` 门面与 `SubmissionResult`/`RevokeResult`/`Decision`，异常边界与拒绝可观测。
- `pipeline.py`：`AlertFeedbackPipeline` 告警适配、`demo` 四路径场景、`bridge` JSONL CLI。
- `benchmark.py`：线性基线对比与 1.05× 门禁。
- `stress.py`：100 分析师并发压力与不变量校验。
- `tests/test_alert_feedback.py`：27 个验收用例。
- `run_checks.sh`：一键自检。

## 设计取舍

- 判定路径对畸形告警 fail-open（按放行并计 `decision_errors`）：抑制组件不能因自身缺陷挡住告警监控；提交路径对畸形反馈 fail-closed（拒绝且不建表）。
- 同一 `(kind, match_key)` 的新反馈覆盖旧抑制（计 `superseded`），保证“同一类问题最新结论生效”且索引不膨胀；需要并存时用不同 `signature`/`rule_id` 或带 `request_id` 的独立目标。
- 组件为进程内状态，不引入数据库/消息队列；多进程/多副本部署时，反馈经 Wazuh API 持久化到既有管理面存储后，可由各副本加载 `suppressions.json` 或扩展为共享表——当前交付边界是可被单进程告警流程直接调用的闭环核心。

## 验收证据

需求逐条对照与实测输出见 `artifacts/verify/alert-feedback/ACCEPTANCE.zh-CN.md` 与同目录日志（`unittest.log`、`benchmark.log/json`、`stress.log/json`、`demo.log`）。
