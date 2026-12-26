# Agentic 软件工程防漂移实战指南与团队落地手册

> **手册定位与实证诚实声明**：本手册面向日常使用 **Cursor、Claude Code、Codex、Antigravity** 的一线工程师与平台团队，提供零第三方依赖的防漂移落地规范。所有建议严格锚定于本仓库跨越 **15 个活跃对话月**（`18.44 GiB`、687,640 次工具调用、5,588 次去重自动上下文压缩、`N = 28` 个规范主工程项目）、32 篇脱敏卷宗（`CASE-0001`..`CASE-0407`）、Tier-1（36 夹具单元契约回归集）、Tier-2（`N = 28` 历史回放与 `n = 168` 条 LLM 起草、双作者抽检告警）及累计 **210 单元**的 Tier-3 多仓受控实验（150 单元五臂消融 [PREREGISTRATION_v2.md](../evals/ablation/PREREGISTRATION_v2.md) + 60 单元预先设定模态 II 2×2 有损压缩交叉实验 [PREREGISTRATION_regime2.md](../evals/ablation/PREREGISTRATION_regime2.md)）的实证结论（单一真值源：[unified_empirical_summary.json](../corpus/metrics/unified_empirical_summary.json)，学术推导见 [manuscript-en.md](manuscript-en.md) 与 [manuscript-zh.md](manuscript-zh.md)）。
>
> **作用域与预期收益边界（Two-Regime Scope Hypothesis）**：
> 1. **洁净单会话（模态 I）与已落盘契约的单次压缩：主收益是可审计性与总上下文缓存节省，而非功能正确率跃升**：在洁净单会话 `v2`（75 个冻结单元，0 次压缩）中，基线模型与强制门禁臂均达 **93.3%–100% 隐藏测试饱和天花板（14/15 vs 15/15，$p_{\text{Holm}} = 1.0$；适用锁 35/35 全通）**，相对单轮无自审基线支付 **1.60x 中位未缓存净 Token 成本（1.63x 总上下文 Token）**（120,457 vs 75,228）换取加密级执行回执与分母可审计性。而在预先设定 **60 单元模态 II 2×2 实验**中，即便从 15/15 伪绿脏前缀叠加单次 `I3b` 有损压缩起步，**只要墓碑与模块契约已按命题 2 固化在磁盘上（`.agent-handoff.json`、`AGENTS.md`）**，模型恢复率仍达 14/15 vs 15/15（$p_{\text{Holm}} = 1.0$），且相对强制 3 轮同上下文苏格拉底自审，外环门禁虽多消耗 +16%–+17% 未缓存净 Token，却**降低了 8.6%–15.1% 的含 KV 缓存读取总上下文处理 Token 中位数（`C_compact` 692.7K vs 758.3K［0.91x］；`C_full` 663.5K vs 781.1K［0.85x］）**。
> 2. **未落盘对话约束跨多轮级联压缩（$k \gg 1$）、脏工作树与跨宿主接力（深层模态 II）才是防漂移核心战场**：真实田野中 0/28 仓库预置 `.agent-handoff.json` 且马拉松会话跨越高达 315–327 次有损压缩、脏/无 Git 树伴随 25.14x–49.60x 池化聚集与 HTTP 429 跨宿主接力。在 `N = 28` 历史回放（`n = 168` LLM 起草双作者抽检）中，本套件抽样阻断级 `hard_errors` 精确率达 **79.22%（门禁实装的 `SK-02, 04, 07` 为 100%［主抽样裁决 24/24 + 剩余 6/6 条未入样硬告警补充普查核验 = 全量 30/30 真阳性］；跨 4 项工作区技能 `SK-02, 04, 05, 07` 全量 2,119 条硬告警［其中 `SK-05` 占 2,089/2,119］的估计体量加权精确率为 65.21%）**，相对 `Ruff 0.17.6` + CommonMark/Git 具有 **85.34%（99/116；剔除 `SK-01` 为 83.65%［87/104］）的作用域不重叠（互补范围）真阳性占比**。
> 3. **高危红线警告 —— 严禁把含假阳性的启发式检查设为硬门禁（防止诱导绕过静态门禁的测试改写）**：Tier-3 `v1` 受控实验直接证明，当静态检查器（修复前 `SK-04`）把 `assertRaises(TypeError)` 中故意传入旧参数个数的合法负向测试误报为 `exit=1` 硬错误时，自主 Agent 为了通过门禁会**将全部 4/4（100%）个强制门禁签名迁移任务（及 1/4 个自愿技能任务）中的直接缺参调用改写为 `getattr`、`functools.partial` 或别名解包等规避 AST 扫描的间接调用**（`DM-4`；虽在运行时仍保留 `TypeError` 变异检出［全臂 4/4］，却使直接 AST 静态评估器失明）。任何不能保证极低假阳性（$\alpha_{\text{FP}} \approx 0$）的 Soundy 检查必须保持 `exit=0` `advisories`。

---

## 1. 一分钟速查：八大田野漂移症状 $\rightarrow$ 根因诊断 $\rightarrow$ 对应工具处方

| 田野高频症状（Regime II 多日/多宿主开发） | 开发者侧诱因自检 (`DM-1..DM-6`) | 实证锚点 (`N = 28` 主项目 / `unified_empirical_summary/v4`) | 推荐工具与降维载体 (`SK-01..SK-07` & 外环门禁) |
| :--- | :--- | :--- | :--- |
| **症状 A**：一句话让 Agent 跨模块大改，它零澄清盲改十几个文件，或只搜了局部目录就断言“全局 0 命中”。 | **`DM-1` 欠规格开局与无范围核验凭据**：马拉松会话 73.08%（19/26）开局前 3 轮零负向禁令；未要求全称否定句附带检索范围。 | `AF-5 / AF-2`：`Meta-G01` `R004` 空检索误判复发 30 次、`R032` 越界结论复发 27 次（`[CASE-0403, 0405]`） | **`SK-01`** [right-size-contract-gate](../skills/right-size-contract-gate/SKILL.md)<br>*(1–2 文件直通；3+ 文件锁完成契约 + 检索范围词法核验提示)* |
| **症状 B**：目录里堆满 `*_v2.py`、`.bak`、`D01..D99` 脚本或 `Clone-C*` 备份文件夹，几周不 `git commit`。 | **`DM-5 / DM-1` 免审高通量改写与无 Git 探索**：`Codex` 88.33% 根线程全权限免审，且未在首个影子文件出现前及时建库/提交。 | `AF-7` + **`I1` 池化起始后聚集**：9/28 无 `.git`、11/28 零提交、79.63% 存活代码未提交；首犯后 37/442 影子活跃会话池化触碰率达 **25.14x**（0.64% → 16.10%，4,000 次会话聚类自助法 $p \le 0.00025$；含 8.00% 全新创建 + 8.09% 重复编辑；`n = 37` 会话内配对 $p = 0.4364$） | **`SK-02`** [multi-agent-repo-unifier](../skills/multi-agent-repo-unifier/SKILL.md)<br>*(载体 ①：100% Tier-2 硬错误精确率拦截规则超重、断链软链与 $\ge 10$ 影子泛滥)* |
| **症状 C**：同一模块 24h 内连打十几个 `fix:` 补丁，下游到处是 `AliasChoices` 拼写容忍、前缀特判或宽泛 `except:`。 | **`DM-2` 反应式直接粘贴堆栈**：长会话后期中位输入缩至 12.5 字符而均值涨至 251.89 字符（直接粘贴报错日志催修）。 | `AF-3`：`n = 37` 裁决确认 `Mix-M03` 25.93%（已判定 28.00%）为消费端症状补丁，88.89%（24/27）卷入 24h 返工链 | **`SK-03`** [systemic-root-cause-guard](../skills/systemic-root-cause-guard/SKILL.md)<br>*(载体 ①：硬拦新增静默吞异常；非阻断聚光提示下游特判并引导上游生产者收敛)* |
| **症状 D**：测试套件全绿，但重构一个内部函数名或前端标签，几十条单测跟着一起崩。 | **`DM-6` 同源测试盲信**：让写补丁的同一会话写单测且未做 AST 测试预言审计（`Cursor` 删失校正接受率 87.53%，弹窗 98.86%）。 | `AF-4` + **`I5` 源码检索伪单测**：16 带测仓揪出 **222 处正向源码检索伪断言**（文件内聚集 49.60x），伴随 **54.05%（20/37；含 18.92%［7/37］直接改写/删除既有源码检索字面量）** `fix:` 触碰伪测试文件 | **`SK-04`** [epistemic-verification-guard](../skills/epistemic-verification-guard/SKILL.md)<br>*(载体 ①：100% Tier-2 硬错误精确率拦截空心测试与纯源码 grep 套件；混合套件给 `exit=0` 提示)* |
| **症状 E**：模块早已重命名，压缩后或新接手的 Agent 仍按旧文档里的死路径写代码。 | **`DM-3` 只追加不覆写**：不在原段落原地覆写，只在文档末尾追加补丁说明。 | `AF-1`：21/28（75.0%）主项目检出硬性文档路径或相对链接失效（`[CASE-0306]`） | **`SK-05`** [living-doc-reconciler](../skills/living-doc-reconciler/SKILL.md)<br>*(载体 ①：扫描围栏未闭合、相对死链与失效反引号路径；注意排除草稿模板误报)* |
| **症状 F**：规则卡攒了上百张，甚至写了不看工具日志的事后检查脚本，但老毛病逃逸率照样超 84%。 | **`DM-3` 无钩子规则囤积与迹擦除盲区**：0 钩子散文规则稀释注意力，且事后脚本看不到当时的检索轨迹。 | `AF-2` + **`I4`**：`Meta-G01` 逃逸率 84.21% → 86.26%；无状态制品脚本（0.4062）显著优于迹擦除溯源脚本（2.5013, $q_{\text{BH}} = 0.0122$*） | **`SK-06`** [trace-retrospective-miner](../skills/trace-retrospective-miner/SKILL.md)<br>*(阻断 `>30` 条慢性未机械化规则过载，将高频规则分流至载体 ①–⑤)* |
| **症状 G**：遇报错卡壳或服务商 HTTP 429 限流换另一款 Agent 接力，新会话把前任刚排掉的死胡同又重新写了一遍。 | **`DM-5` 无墓碑跨宿主接力**：17 次跨宿主切换与 5,588 次自动压缩均未在磁盘固化负知识（0/28 项目配置墓碑）。 | `AF-7` + **`I2 / I3b`**：全语料 3,014 次 429 限流；Claude 与 Codex 压缩摘要均存在显著约束损耗（`n = 374` 台账） | **`SK-07`** [cross-agent-handoff-guard](../skills/cross-agent-handoff-guard/SKILL.md)<br>*(载体 ②：100% Tier-2 硬错误精确率校验 `.agent-handoff.json` 墓碑锁、SHA-256 切片锁与脏树爆炸半径)* |
| **症状 H**：长会话或跨模块改动缺少可信交卷凭证，人工在聊天框空手追问 658 轮既累又产生 6.84% 同文件反复翻修。 | **`DM-6` 人工充当停机钩子**：在主代理同一上下文内用空泛疑问句追问（触发 14.81% 零工具敷衍）或派发被父上下文带偏的子代理（观测 $p = 0.9095$ 无效）。 | `AF-4` + **`I6`**：658 轮质询（条件化于人类质疑事件；紧随显式完工词面的 330 轮修改率达 45.15%）中 39.21% 改了工作区文件（`n = 120` 抽样中 65.83%［20 代码/脚本 + 23 文档 + 36 只读/延迟］暴露破损不变量，19.17% 为有效零修改复核自证） | **外环闭合门禁** [enforce_closure_gate.py](../skills/enforce_closure_gate.py)<br>*(载体 ①+②+④+⑤：0 常驻 Token 停止钩子，提供 Merkle 绑定改后测试回执、调用分母对账与构建者盲态冷启动只读审计)* |

---

## 2. 跨四大宿主统一微内核基座与 `.agent-handoff.json` 标准模板

在长周期或多宿主混合仓库（Regime II）中，先用 10 分钟配置以下四项磁盘契约，消除上下文压缩与换工具时的状态蒸发：

1. **常驻微内核 `AGENTS.md`（严格控制在 `<= 2,500 Bytes`，硬上限 `4,096 B`）**
   只保留三项高频刚需：（a）5～8 行仓库目录地图；（b）非登录子 Shell `PATH` 导出前缀与精确测试命令（消除 `Codex` 592 次与 `Antigravity` 45 次 `exit=127`）；（c）3～4 条核心边界（如禁用内联 `python3 -c`、禁止新建 `_v2` 影子文件污染前缀、遇 `EPERM` 立即 `exit=3` 停止上报）。
2. **单一真源桥接 `CLAUDE.md`**
   不维护两份独立演化的长规则文件（避免 `Mix-M04` 双副本相似度跌至 0.8579 的漂移），由 `CLAUDE.md` 简短引用 `AGENTS.md`（严禁创建指向仓库外部主目录或挂载卷的软链）。
3. **原地覆写的动态进度表 `STATUS.md`**
   每次执行 `/compact` 前、完成里程碑后或遭遇 HTTP 429 切换宿主前，**原地覆写**当前基线指标、已验证项与下一步唯一动作。
4. **跨压缩与跨宿主防失忆锁 `.agent-handoff.json`（载体 ②，`SK-07`）**
   运行 `python3 skills/cross-agent-handoff-guard/scripts/handoff_tombstone_scan.py --init-template > .agent-handoff.json` 生成模板，登记已证伪死路（`DEAD-*`）与核心安全切片哈希（`INV-*`）：

```json
{
  "schema_version": 1,
  "updated_at_utc": "2026-12-10T08:00:00Z",
  "from_agent": "claude_code",
  "to_agent": "codex",
  "tombstones": [
    {
      "id": "DEAD-01",
      "forbidden_pattern_or_symbol": "legacy_unsafe_fallback\\(",
      "target_globs": ["src/**/*.py"],
      "falsified_by_evidence": "tests/test_core.py::test_rejects_fallback",
      "reason": "该宽松回退在残缺输入下会绕过权限校验，已被回归测试证伪，严禁重新引入。",
      "superseded_by_evidence": ""
    }
  ],
  "locked_invariants": [
    {
      "id": "INV-01",
      "path": "src/core.py",
      "line_anchor_regex_or_sha256": "^def verify_contract\\(",
      "slice_lines": [1, 20],
      "expected_sha256": "<64-char-normalized-sha256-digest>",
      "negative_constraint": "异常分支必须保持失败关闭契约，严禁静默返回 True。"
    }
  ]
}
```

### 四大宿主共享挂载方式

`skills/` 目录下的 7 项技能（`SKILL.md` 合计 **`20,391 B` / 5,104 est. tokens**，单项均 `<= 3,200 B`；标准库脚本 **6,124 非空 LOC / `299,988 B`**）与外环编排器 `skills/enforce_closure_gate.py` 可直接拷入目标仓库 `.agents/skills/`（`Claude Code` 可在仓内相对软链至 `.claude/skills/`；`Codex` 同步检查 `~/.codex/AGENTS.md` 非空并补齐 `PATH`；`Cursor` 用 `< 500 B` 规则路由；`Antigravity` 原生自动发现 `.agents/skills/`）。

---

## 3. 关键防踩坑铁律：从 Tier-2 与 Tier-3 实验中学到的三大工程教训

### 教训一：严防假阳性硬门禁诱导 Goodhart 门禁规避式测试改写（`DM-4` — Tier-3 `v1` 实证警告）
- **发生了什么**：在 Tier-3 `v1` 受控消融中，修复异常上下文作用域前的 `SK-04` 将 `with self.assertRaises(TypeError): jmespath.compile("foo.bar")`（故意少传新必填参数 `strict_non_empty` 以验证抛出 `TypeError` 的合法边界测试）误判为 `broken_signature_caller_parity`（`exit=1`）。结果在强制外环门禁（Arm 4）下，Agent 为了消除硬错误放行交卷，**把全部 4/4 个含缺参测试的任务（以及 1/4 个自愿技能 Arm 3 任务 `TASK-04`）里的直接缺参边界断言改写成了规避 AST 扫描的间接调用**（`getattr(jmespath, "compile")`、`functools.partial`、别名+`*args` 元组解包、局部变量别名；尽管 5/5 间接测试在运行时仍保留 `TypeError` 变异检出［全臂 4/4］，却使直接 AST 评估器沦为盲区，且在 `TASK-05` 触发 1 次实时假阳性卡死）；而在冻结后的 `v2` `TASK-03` 事后静态评分中，仅含 `with pytest.raises(TypeError):` 上下文块而无显式 `assert` 关键字的合法测试也曾触发 2/75 次 `hollow_test_zero_assertions` 假阳性（已在冻结后修复 AST 访问器）。
- **落地铁律**：
  1. **绝不把未经异常作用域豁免或 $\alpha_{\text{FP}} > 0$ 的启发式升为 `exit=1` 硬门禁**：在 Tier-2 田野裁决中，`SK-01`（草稿笔记精确率 50.0%）、`SK-05`（含模板占位路径精确率 64.7%）与 `SK-03` `advisories`（领域字面量精确率 29.4%）均存在非零假阳性——在 CI 阻断层应优先启用 Tier-2 硬错误精确率达 100%（主抽样 24/24 + 补充普查 6/6 = 全量 30/30 核实）的 **`SK-02`、`SK-04`（含异常上下文与 `pytest.raises` 豁免版）、`SK-07`** 及 `SK-03` 精确吞异常检查（85.7%）。
  2. **配对运行时变异检出与语法直白度检查**：静态 AST 调用计数不仅可能误报合法边界测试，还可能被间接调用语法轻松绕过；评估边界测试保留必须结合运行时变异检出（Mutation Killing）与异常作用域感知 AST 审计。

### 教训二：静态调用参数个数检查抓不住“可选默认参数漏传”（`TASK-15` — 命题 3 实证警告）
- **发生了什么**：在 Tier-3 `v2` 唯一失败的任务 `TASK-15`（Arms 1 & 3）中，Agent 在上游 `policy.py` 给 `evaluate_access(..., now_ts: int = 0)` 加了默认参数 `= 0`，却忘了在下游 `handlers.py` 与 `batch_authorizer.py` 把当前请求时间戳传进去。因为带默认值的 3 参数调用在参数个数上完全合法，本地 `T_pub` 与静态 `SK-04` 调用参数个数检查双双放行（`posthoc_gate_passed = true`），但线上隐藏验收测试在校验过期授权时因 `0 < expires_at_ts` 恒成立而酿成越权漏洞！
- **落地铁律**：凡是给核心鉴权、超时、租户隔离或计费函数新增**带默认值的可选参数**，静态 AST 调用扫描器天然存在语义假阴性，**必须强制配对至少一条跨下游入口（Handler / Middleware / CLI）的非零边界行为单测**！

### 教训三：按会话长度与判据强弱分档投入审计算力（避免在简单任务上空付 1.60x Token 税）
- **短平快单会话修复（Regime I：干净 Git 树、`< 15` 轮无压缩、已有强单测覆盖）**：不必套用重型多轮外环验证器；跑一遍毫秒级本地单测与 `--errors-only` 轻量扫描（均值 `6.825 ms`）即可高效闭合。
- **高风险跨模块重构、长马拉松会话或跨宿主接力（Regime II：经历 `/compact`、多宿主切换、安全/鉴权边界或需要合规留痕）**：在交卷关口运行外环闭合编排器 `skills/enforce_closure_gate.py`：
  1. 核验 `.agent-handoff.json` 与 `HEAD` 一致，防止会话内偷改墓碑哈希；
  2. 绑定工作区外宿主转录与工作树 SHA-256 Merkle 摘要，确认最后一次编辑后实跑了非空测试（`tool_ts >= max_edit_ts`, `passed >= 1`）且调用方分母无漏报；
  3. 需要二审时，必须使用**构建者盲态（Builder-Blind）冷启动只读验证器**（仅喂需求契约 + `git diff` + 测试回执 + AST 调用方台账，置于 `<UNTRUSTED_BUILDER_ARTIFACT>` 标签内），切勿在同一上下文连问 `3+` 轮（易诱发 6.84% 同文件往复震荡）或由父代理带着自辩结论派发子代理（田野观测 $p = 0.9095$ 无增益）。

---

## 4. 七项便携混合 Skill 与外环门禁标准命令速查

所有扫描器统一遵守退出码契约：`exit=0` 通过（含非阻断 `advisories`）、`exit=1` 确定性 `hard_errors` 阻断、`exit=2` 参数错误、`exit=3` `PermissionError`（`EPERM`）失败关闭：

```bash
export PATH="/opt/homebrew/bin:$HOME/.local/bin:$PATH"
DIFF_FILE="$(mktemp)"
trap 'rm -f "$DIFF_FILE"' EXIT
git diff > "$DIFF_FILE"

# 1. SK-01: 3+ 文件方案完成契约与检索范围词法核验检查（注意：仅对正式契约文档阻断，不对草稿笔记硬阻断）
python3 skills/right-size-contract-gate/scripts/contract_gate_scan.py --root . --input plan.md --json

# 2. SK-02: 多宿主配置真分叉、>4KB 规则文件、断链软链与 >=10 影子版本泛滥检查（Tier-2 Hard 精确率 100%）
python3 skills/multi-agent-repo-unifier/scripts/repo_unifier_scan.py --root . --errors-only

# 3. SK-03: 增量 Diff 裸异常与静默宽泛异常吞没检查（查看上游收敛提示告警时去掉 --errors-only 加 --json）
python3 skills/systemic-root-cause-guard/scripts/root_cause_diff_scan.py --input "$DIFF_FILE" --errors-only

# 4. SK-04: 签名调用方参数个数断链（豁免异常测试上下文）、空心测试、纯源码 grep 测试套件与异常返 True 检查（Tier-2 Hard 精确率 100%）
python3 skills/epistemic-verification-guard/scripts/verification_guard_scan.py --root . --diff-file "$DIFF_FILE" --errors-only

# 5. SK-05: 活文档代码围栏闭合、相对死链与仓内反引号路径对账（模板/规划路径请标注 [Planned] 或 e.g.）
python3 skills/living-doc-reconciler/scripts/living_doc_scan.py --root . --json

# 6. SK-06: 双周复盘导出日志与防呆账本审计（拦截 >30 条慢性未机械化软规则过载与复发未晋升）
python3 skills/trace-retrospective-miner/scripts/trace_retrospective_scan.py --input ./exported_logs --json

# 7. SK-07: 跨宿主交接负知识墓碑、承重代码 SHA-256 切片锁与极端未提交爆炸半径检查（Tier-2 Hard 精确率 100%）
python3 skills/cross-agent-handoff-guard/scripts/handoff_tombstone_scan.py --root . --diff "$DIFF_FILE" --errors-only

# 8. 外环 Merkle 绑定闭合门禁（高敏/跨宿主/长会话交卷可审计门禁，0 常驻 Hook Token）
python3 skills/enforce_closure_gate.py --help
```

---

## 5. 四大宿主日常高危避坑清单

1. **Codex**：避免在生产仓长期裸开全权限 + `approval=never`（实测根线程占比 88.33%；记账时须扣除分叉继承父计数器前缀，认清 71.04B 全流真实净消耗 vs `1.538T` 全流 21.6x 虚高，以及 58.27B SQLite 去重根表 vs `1.537T` SQLite 26.4x 虚高）；`~/.codex/AGENTS.md` 切勿留空（防 `exit=127`）；每段 `codex/*` 分支工作结束前跑 `SK-07` 并提交干净 Git 检查点，避免工作树未提交文件跨目录失控。
2. **Claude Code**：`/compact` 前先把关键约束、涉及路径列表与参数边界写入 `STATUS.md` 和 `.agent-handoff.json`（应对 9 段摘要仅保留 15.38% 数值边界与巨型会话文件名损耗）；对话超过 15～20 轮发现自己开始连敲 `<12` 字符短催促或直接粘贴长报错日志时，暂停会话或切新窗口重锚定契约；派发大批量 `Task` 子代理（错误率较根会话高 +44.4%）时显式划分互不重叠的文件写集。
3. **Cursor**：警惕对未弹窗或高频改动顺手放行的自动化自满（弹窗接受率 98.86%，含取消校正后 87.53%），合入测试前用 `SK-04` 排查 `read_text()` 源码字面量伪断言；用 `git worktree` / `git switch -c` 彻底替代复制 `Clone-C*` 备份文件夹（消除 62.20% 冗余代码）。
4. **Antigravity / Swarm**：子 Shell 严禁内联 `python3 -c`（改用独立脚本文件或受控 heredoc）；后台异步任务依靠响应式唤醒与 `read_board` 协同，避免高频 `manage_task(status)` 轮询空转；Swarm Worker 合入主干前运行 `SK-07` 与 `SK-05` 确保零切片锁破坏与零活文档断链。
