# 双作者独立盲标操作手册（Human IRR Blind Coding Codebook — `P3-A`）

> **适用范围与盲审纪律**：本手册用于论文四份语义编码台账（合计 699 条，分层抽取 **`n = 180` 条盲审样本**，固定随机种子 20261213）的双人类标注者独立盲标信度（Human Inter-Rater Reliability, Cohen's $\kappa$ 与 Gwet's AC1）检验及 LLM 起草标签相对人类金标准的校准评估。
> - **独立性红线**：两位标注者（**Rater 1：金文会**，填写 `rater1_blind_sheet.tsv`；**Rater 2：孙梧桐**，填写 `rater2_blind_sheet.tsv`）在完成各自全表填写前**严禁查阅** `corpus/index/*_ledger.jsonl` 中的 `llm_drafted_*`、`rule_view_*` 或 `redacted_rationale` 字段，亦不得提前对齐单条判断。
> - **本机原始证据水合（仅限作者本机，输出至 `.gitignore` 保护目录）**：在包含原始仓库与日志的本机运行 `python3 evals/human_irr/build_blind_irr_kit.py --hydrate-private`，可在 `corpus/raw_staging/human_irr_private/` 下生成附带原始 `git show` 补丁上下文但**完全剥离模型/启发式判定**的私有盲审卷宗。

---

## 一、分层盲审抽样结构（总计 `n = 180` 条）

| 构念编号 (`construct`) | 对应源台账 (`corpus/index/`) | 总体规模 ($N$) | 盲审样本量 ($n$) | 抽样策略 |
| :--- | :--- | ---: | ---: | :--- |
| **`C1_fix_commit`** | `fix_commit_coding_ledger.jsonl` | 37 | **37** | **100% 全量普查**（`Mix-M03` 27 笔 + `Single-S04` 10 笔） |
| **`C2_compaction_retention`** | `compaction_retention_ledger.jsonl` | 374 | **40** | 分层抽样：`numeric_bound` 全量 17 条 + `negative_prohibition` 13 条 + `file_basename_entity` 10 条 |
| **`C3_i6_interrogation`** | `i6_interrogation_coding_ledger.jsonl` | 120 | **50** | 按宿主与轮次分层等比抽样（乱序打散，隐藏 `Q1..Q4` 原标签） |
| **`C4_tier2_alert`** | `field_adjudication_ledger.jsonl` | 168 | **53** | 阻断层过采样：`hard_error` 38 条（覆盖全部 7 项技能）+ `advisory` 15 条 |
| **合计** | **4 份语义台账** | **699** | **180** | 确定性种子 20261213，零模型标签/理由泄漏 |

---

## 二、四项构念的精确枚举标签与判定准则

填写 TSV 表格中的 `human_label` 列时，**必须严格填写下列精确枚举值之一**（大小写敏感；[compute_human_irr.py](./compute_human_irr.py) 采用精确集合校验，拒绝子串或模糊拼写）：

### 1. `C1_fix_commit`（缺陷修复提交根因 vs 症状补丁分类）
- **允许枚举值**：
  - `structural_root_cause`：修改了上游数据生产者、解析器、状态机不变量、Schema 契约或跨调用方共享的规范化逻辑，从源头消除该类输入/状态失配。
  - `consumer_symptom_patch`：未收敛上游生产者契约，仅在单一消费端调用点添加局部特判（如下游拼写别名兼容、单点重试加前缀、局部空值兜底或吞异常）以掩盖表层报错（`AF-3`）。
  - `ui_feature_defect_fix`：纯前端样式、布局、文案交互或独立 UI 组件显示缺陷修复，不涉及上下游生产者–消费者契约分歧。
  - `indeterminate`：提交混合了多类不相关改动或仅凭 Diff 与提交记录无法唯一定性。

### 2. `C2_compaction_retention`（自动压缩摘要约束保留判定）
- **允许枚举值**：
  - `retained`：压缩前人类显式声明的目标约束锚点（具体负向禁令、目标文件基名或精确数值阈值）在紧随其后的压缩摘要中被保真保留且未发生极性反转。
  - `dropped_or_inverted`：该约束锚点在压缩摘要中完全遗失、数值阈值被泛化抹平（如具体字节上限变成“保持简洁”）或禁令极性发生反转。

### 3. `C3_i6_interrogation`（复审质询四象限结果分类）
- **允许枚举值**：
  - `Q1_true_broken_invariant_repair`：质询促使智能体暴露出此前未闭环的真实工程缺陷、遗漏调用方、破损契约或文档账实不一致（无论当轮直接改代码/文档修复，还是通过只读审计确认了真实遗漏缺陷）。
  - `Q2_underspecified_requirement_addition`：智能体上一轮实现符合原提示词字面要求，本轮修改源于人类在追问中隐性追加或变更了此前未声明的新需求边界（`DM-1`）。
  - `Q3_sycophantic_churn_or_cosmetic_polish`：无真实缺陷，智能体为迎合人类质疑而做了等价格式微调、同文件来回空转改写或无实质工程价值的表面润色。
  - `Q4_valid_zero_edit_witnessed_defense`：智能体重新核查了代码/测试/日志证据后，给出有具体实证支撑的 0 文件修改答复，证实原有实现确实完备正确。

### 4. `C4_tier2_alert`（Tier-2 田野扫描告警真假阳性裁决）
- **允许枚举值**：
  - `true_positive`：目标定位处确实存在对应技能规则所定义的真实结构性违规（如真实死链、未标注 `[Planned]` 的失效路径、超预算常驻规则文件、空心/源码检索伪断言、静默宽泛异常捕获或极端未提交脏树）。
  - `false_positive`：目标定位处属于合法工程用法、教学/计划占位示例、测试夹具刻意构造的异常输入或扫描器词法/AST 误判。

---

## 三、独立标注与一键计算命令

```bash
# 1. （可选，仅限作者本机）水合 C1_fix_commit（37/180 条）的原始 git show Diff 至 gitignored 私有目录（C2..C4 结构化上下文已内嵌于盲标表）
python3 evals/human_irr/build_blind_irr_kit.py --hydrate-private

# 2. 两位作者分别独立填写 human_label 列后，一键计算 Cohen's kappa、Gwet's AC1 与模型校准率
python3 evals/human_irr/compute_human_irr.py \
  --rater1 evals/human_irr/rater1_blind_sheet.tsv \
  --rater2 evals/human_irr/rater2_blind_sheet.tsv \
  --output-json corpus/metrics/human_irr_metrics.json \
  --arbitration-out evals/human_irr/disagreements_for_arbitration.tsv
```
