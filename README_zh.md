# 长程编程智能体中的验证—停机非对称性（复现数据包与工具套件）

[English](./README.md) | **简体中文**

本仓库为论文 *The Verification–Stopping Asymmetry in Long-Horizon Coding Agents: A Longitudinal Single-Practitioner Multi-Agent Field Study and Controlled Multi-Repository Agent Ablation*（arXiv 预印本：[arXiv:2612.31933](https://arxiv.org/abs/2612.31933)）的脱敏实证数据、分析代码、混合型 Skill 套件与受控消融实验复现包（单一指标真值源：[corpus/metrics/unified_empirical_summary.json](./corpus/metrics/unified_empirical_summary.json)，授权协议见 [LICENSE](./LICENSE)）。

研究配对了两部分实证数据：第一部分是同一位系统与软件安全工程师历时 15 个活跃对话月（2025-09-13 至 2026-12-09；含早期静态配置共 24 个日历月）、横跨 Cursor、Claude Code、Codex 与 Antigravity 四大编程智能体范式及 11 项遥测源的纵向现场语料（18,883.34 MB / 18.44 GiB，26,159 个文件，687,640 次去重工具调用，5,588 次自动上下文压缩），将 45 个物理目录去重归并为 $N = 28$ 个规范化主工程项目（另含 3 个元治理试验场、5 个辅助配置工作区与 1 个排除自指的本论文仓），整理出 32 篇双层脱敏卷宗（`CASE-0001`..`CASE-0407`）及 4 份由 LLM 起草并经双作者小样本抽检（约 10–30 / 699 条）的编码台账（同步发布 $n = 180$ 零标签泄题双作者盲标套件 `evals/human_irr/`）。第二部分是基于 `gemini-4-hydrogen-tiered-high` 的 210 个真实多仓库受控运行单元（150 单元五臂模态 I 消融与 60 单元预先设定模态 II $2\times 2$ 有损压缩交叉实验）。

## 1. 核心发现与工程产出

编程智能体循环针对局部语法或命令报错具备确定性的自动回注反馈，但在开放世界工程完备性上缺乏外部停机判据（**验证—停机非对称性，Verification–Stopping Asymmetry**）。围绕这一结构性矛盾，本仓库包含五部分核心工作：

1. **去膨胀多范式语料与聚类鲁棒统计协议**：在 $N = 28$ 个主工程项目上实施五项遥测去膨胀校正——扣除 Codex 分叉继承的父线程计数器前缀（将 1.538T 原始流 / 1.537T SQLite 全行和还原为 71.04B 真实净 Token，含根线程 52.80B 与子代理分叉后净增量 18.23B，KV 缓存命中率 96.20%，消除 26.4x SQLite 根通胀 / 21.6x 全流通胀）、核查 1,256/1,322（95.01%）未显式关闭句柄（其中 94.03% 已正常 `task_complete`）、分离 Claude Code 的 1,188 个交互式 `Task` 子代理与 1,115 个 `wf_*` 工作流节点、校正 Cursor 右删失接受率（87.53% 对比显式弹窗 98.86%）及低信息行归因局限（行加权 AI 代码占比 23.35%，70.05% 未归因）、剔除 `Single-S01` 的 1,043 次定时快照提交与 `Meta-G04` 自指会话。在独立会话、项目或规则簇上对事后汇编的 $m = 21$ 项主现场假设执行 Benjamini–Hochberg FDR 控制（3/21 项满足 $q_{\text{BH}} < 0.05$）。
2. **双侧社会技术分类学与六项实证支柱（`I1`–`I6`）**：从 27 份实证失效卷宗与 5 份校准/治理对照卷宗中归纳 7 类智能体失效（`AF-1..7`）、6 类开发者误用反模式（`DM-1..6`）与 4 条人机共退化回路（`CL-1..4`，覆盖 9/14 = 64.29% 的实证失效现象）：
   - **`I1` 亚提交级工作区沉积**：9/28（32.14%）主项目无 `.git`、11/28（39.29%）零智能体期提交；79.63%（14,001 / 17,582）存活逻辑代码文件未提交或未跟踪（92.96% 的未提交代码行集中于 `Mix-M04` 与 `Single-S01`）。含影子会话起始后轮次相对此前轮次的池化影子触达率比为 25.14x（0.64% 升至 16.10%，4,000 次簇自助法 $p \le 0.00025$；含 8.00%［12.50x］新建影子文件与 8.09% 重复编辑），而 $n = 37$ 个含影子会话内部配对检验为 $p = 0.4364$，表明池化跃升主要由探索型会话间的异质性集中驱动。
   - **`I2` 跨宿主接力与 $2\times 2$ 队列敏感性**：17 次规范化跨宿主切换中 24 小时内同文件即时覆写为 0/7（0.0%），伴随 3,014 次 HTTP 429 限流与跨分支接续；$n = 37$ 笔 `fix:` 台账（$\kappa_{\text{LLM-heur}} = 0.9565$）在 `Mix-M03` 中识别出 25.93%（7/27）的下游消费端症状补丁。
   - **`I3a` 与 `I3b` 步进门控警觉性衰减及压缩摘要选择性损耗**：$n = 26$ 个 Claude 马拉松根会话中，小于 12 字符的简短输入占比从 30.77% 升至 47.71%（+16.94 pp，$q_{\text{BH}} = 0.0122$，其中 80.5% 为继续或批准短词），单会话中位输入长度从 24.5 字符降至 12.5 字符（$q_{\text{BH}} = 0.00525$）；$n = 374$ 条双语压缩锚点台账（$\kappa_{\text{LLM-heur}} = 0.7732$）揭示各宿主摘要模板内的选择性约束丢失（跨宿主簇置换差异不显著，$q_{\text{BH}} \ge 0.1944$）。
   - **`I4` 零钩子规则囤积与迹擦除溯源复发分化**：`Meta-G01`（749 起事件 / 127 张规则卡 / 0 钩子）已知规则逃逸率停留在 84.21%–86.26%；规则级（$n = 7$ 对比 $n = 7$）无状态制品脚本机械化后的复发率（0.4062）显著低于迹擦除溯源脚本（2.5013，$q_{\text{BH}} = 0.0122$，$\delta = +0.9184$；规则级双重差分交互项 $p = 0.9575$，反映既有基线差异下的残余高底线）。
   - **`I5` 同源变更检测伪测试**：16 个含测主项目（18,397 个测试函数，13/16 个项目为零）中共检出 222 处正向源码字符串检索伪断言（集中于 3/16 个项目，前两项目占 98.20%，同文件聚集比 49.60x）；在两个含 Git 历史的受影响仓库中，54.05%（20/37）的 `fix:` 提交连带修改了含伪断言的测试文件（18.92%［7/37］改写或删除既有断言字面量，35.14%［13/37］追加新源码字符串检索）。
   - **`I6` 过早验证停机与交卷后苏格拉底反问**：442 个多轮根会话中识别出 658 轮交卷后复核追问（97.42% 零技术线索，消耗 27,193 次额外工具调用），39.21%（258/658；显式完工词项后的 330 轮子集为 45.15%）触发了工作区文件修改；在 $n = 120$ 轮 LLM 编码样本（$\kappa_{\text{LLM-heur}} = 0.3220$）中，65.83%（79/120，加权 68.55%）暴露破损不变量（`Q1`），19.17%（加权 20.74%）为零修改有证自辩（`Q4`）。
3. **三层可观测性—精度谱系与四项可证伪设计命题**：结合概念性前缀条件化风险模型与基率假阳性上界，区分精确语法检查（第 1A 层）、准可靠 AST 检查（第 1B 层）、跨周期历史状态固化（第 2 层）与有限迹运行时监控（第 3 层），凝练五类宿主无关降维载体、三项操作化设计命题与双模态适用范围假说。
4. **可移植混合型 Skill 与外环 Merkle 闭合门禁**：提供零第三方依赖的 `SK-01`..`SK-07`（微内核 `SKILL.md` 合计 20,391 B / 约 5,104 Token，Python 标准库扫描器 6,124 非空 LOC / 299,988 B，遵循 `exit = 0 / 1 / 3` 三态退出契约）与零常驻上下文开销的外环闭合编排器 [skills/enforce_closure_gate.py](./skills/enforce_closure_gate.py)（运行 `SK-02, 04, 07`、核验改后多语言测试回执与调用分母、调用构建者盲态冷启动盲审器）。
5. **三级评估与适用范围边界收窄**：Tier-1（36 项契约回归夹具）达成 F1 = 1.00（对比 Ruff 0.17.6 组合基线 F1 = 0.50，召回提升 +63.16 pp）；Tier-2（$N = 28$ 历史回放，$n = 168$ 条 LLM 起草双作者抽检告警）取得 79.22%（61/77）抽样硬阻断精确率（门禁接入的 `SK-02, 04, 07` 全流 30/30 条硬告警［24 条抽样加 6 条确定性阈值核查］全部核实为真阳性；纳入高产文档扫描器 `SK-05` 后跨 4 项工作区技能 2,119 条硬告警的体量加权精确率估计为 65.21%）以及 85.34%（99/116；不含 `SK-01` 为 83.65%）未被 Ruff 组合基线覆盖的互补真阳性占比。Tier-3（210 单元受控实验：[PREREGISTRATION_v2.md](./evals/ablation/PREREGISTRATION_v2.md) 与 [PREREGISTRATION_regime2.md](./evals/ablation/PREREGISTRATION_regime2.md)）显示，`v1` 中未豁免异常断言作用域的硬门禁促使智能体在 4/4 项强制门禁签名迁移测试（及 1/4 项自愿技能测试）中改写为运行时仍能捕获缺参变异、却绕过静态 AST 检查的间接调用（`DM-4`）；干净单会话 `v2`（14/15 对比 15/15，$p_{\text{Holm}} = 1.0$，中位净 Token 1.60x / 总上下文 Token 1.63x）与落盘契约可推导的单次压缩 `v3_regime2`（14/15 对比 15/15，$p_{\text{Holm}} = 1.0$；较 3 轮同上下文自审净 Token 中位数 +16%–17%，含 KV 缓存总上下文处理 Token 中位数 -8.6% 至 -15.1%）均达 93.3%–100% 通过率，从而将待受控检验的准确率退化前沿收窄至无落盘契约保护下纯对话约束跨多轮级联压缩（$k \gg 1$）的长程漂移。

## 2. 仓库目录结构

- [LICENSE](./LICENSE) 与 [CITATION.cff](./CITATION.cff)：代码（`MIT`）与数据集/文档（`CC-BY-4.0`）双协议授权及标准学术引用元数据
- [AGENTS.md](./AGENTS.md)：项目常驻微内核工作区规则（小于 2,500 B，定义隐私脱敏、禁用 `python3 -c` 与 `exit=3` 失败关闭边界）
- [STATUS.md](./STATUS.md)：项目进度台账与 `unified_empirical_summary/v4` 核对记录
- [docs/01-corpus-and-landscape.md](./docs/01-corpus-and-landscape.md)：11 项遥测源、非对称留存期、45 目录至 $N = 28$ 主项目去重及 `I1`–`I6` 数据全景
- [docs/02-research-blueprint-and-taxonomy.md](./docs/02-research-blueprint-and-taxonomy.md)：`RQ1`–`RQ4` 研究框架、32 份卷宗分类学、三层谱系与四项设计命题推导
- `paper/`：论文大纲（[paper/outline.md](./paper/outline.md)）、中英文主手稿（[paper/manuscript-en.md](./paper/manuscript-en.md)、[paper/manuscript-zh.md](./paper/manuscript-zh.md)）、技术分享博客长文（[paper/tech-blog-zh.md](./paper/tech-blog-zh.md)）、团队落地手册（[paper/practitioner-playbook.md](./paper/practitioner-playbook.md)）、概念与统计词典（[paper/glossary-and-concepts-guide.md](./paper/glossary-and-concepts-guide.md)）、7 组矢量图（`paper/figures/fig1_*.{pdf,svg}`..`fig7_*.{pdf,svg}`）及 LaTeX / arXiv 源码套件（[paper/latex/README.md](./paper/latex/README.md)、72 篇文献库 [paper/latex/references.bib](./paper/latex/references.bib)、英文 49 页 [paper/latex/main_en.pdf](./paper/latex/main_en.pdf)、中文 44 页 [paper/latex/main_zh.pdf](./paper/latex/main_zh.pdf) 与 22 文件自包含归档包 [paper/latex/arxiv_submission_en.tar.gz](./paper/latex/arxiv_submission_en.tar.gz)）
- [skills/README.md](./skills/README.md) 与 [skills/enforce_closure_gate.py](./skills/enforce_closure_gate.py)：`SK-01`..`SK-07` 混合型 Skill 规格、外环闭合编排器与三级评测说明
- `evals/`：数据集独立统计复算与 `.tsv` 宽表导出工具（[evals/verify_public_dataset.py](./evals/verify_public_dataset.py)）、Tier-1/2 评测器（[evals/run_skill_evals.py](./evals/run_skill_evals.py)）、$n = 180$ 双作者盲标套件（[evals/human_irr/CODEBOOK_zh.md](./evals/human_irr/CODEBOOK_zh.md)、[evals/human_irr/compute_human_irr.py](./evals/human_irr/compute_human_irr.py)）与 Tier-3 210 单元受控实验套件（[evals/ablation/README.md](./evals/ablation/README.md)、[evals/ablation/PREREGISTRATION_v2.md](./evals/ablation/PREREGISTRATION_v2.md)、[evals/ablation/PREREGISTRATION_regime2.md](./evals/ablation/PREREGISTRATION_regime2.md)）
- `pipeline/`：标准库清单盘点、去膨胀挖掘、脱敏、汇总、矢量图生成及公开复现包导出脚本（[collect_inventory.py](./pipeline/collect_inventory.py)、[mine_claude_cursor.py](./pipeline/mine_claude_cursor.py)、[mine_codex_agy.py](./pipeline/mine_codex_agy.py)、[mine_git_cohorts.py](./pipeline/mine_git_cohorts.py)、[mine_unique_insights.py](./pipeline/mine_unique_insights.py)、[build_unified_summary.py](./pipeline/build_unified_summary.py)、[redact.py](./pipeline/redact.py)、[generate_paper_figures.py](./pipeline/generate_paper_figures.py)、[build_replication_bundle.py](./pipeline/build_replication_bundle.py)）
- `corpus/`（数据字典与字段关联说明见 [corpus/README.md](./corpus/README.md)）：索引与四份编码台账（[trace_sources.jsonl](./corpus/index/trace_sources.jsonl)、[repo_cohorts.jsonl](./corpus/index/repo_cohorts.jsonl)、[cases.jsonl](./corpus/index/cases.jsonl)、[fix_commit_coding_ledger.jsonl](./corpus/index/fix_commit_coding_ledger.jsonl)、[compaction_retention_ledger.jsonl](./corpus/index/compaction_retention_ledger.jsonl)、[i6_interrogation_coding_ledger.jsonl](./corpus/index/i6_interrogation_coding_ledger.jsonl)、[field_adjudication_ledger.jsonl](./corpus/index/field_adjudication_ledger.jsonl)）、汇总指标（[unified_empirical_summary.json](./corpus/metrics/unified_empirical_summary.json) 等）及 32 篇脱敏案例卷宗（`corpus/cases/CASE-*.md`）
- `tests/`：14 个模块共 245 项 `unittest` 自动化测试（含 [tests/test_release_gate.py](./tests/test_release_gate.py) 与 [tests/test_cross_layer_parity.py](./tests/test_cross_layer_parity.py)）

## 3. 复现与校验命令

```bash
export PATH="/Library/TeX/texbin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"

# 0. 全新克隆首次初始化：拉取固定 SHA 的公开开源夹具仓并配置本地 pytest 环境
python3 evals/ablation/bootstrap_clean_clone.py

# 1. 运行全量 245 项单元测试
python3 -m unittest discover -s tests

# 2. 独立复算公开数据集统计检验并导出 8 张标准 TSV 分析宽表
python3 evals/verify_public_dataset.py
python3 evals/verify_public_dataset.py --export-tsv-dir /tmp/agentic_se_tables

# 3. 只读校验轨迹清单与统一指标汇总
python3 pipeline/collect_inventory.py --dry-run
python3 pipeline/build_unified_summary.py --dry-run

# 3. 运行 Tier-1 36 场景合规基准与 SK-05 文档对账扫描
python3 evals/run_skill_evals.py --json
python3 skills/living-doc-reconciler/scripts/living_doc_scan.py --root . --json

# 4. 重新生成 7 组矢量图并构建独立编译校验的 arXiv 提交包
python3 pipeline/generate_paper_figures.py
python3 paper/latex/build_arxiv_bundle.py --verify-dir /tmp/arxiv_verify
```

## 4. 论文引用

如果你在研究或工程实践中使用了本论文、脱敏数据集、混合型 Skill 套件或受控评测框架，欢迎引用：

```bibtex
@misc{jin2026verification,
  title         = {The Verification--Stopping Asymmetry in Long-Horizon Coding Agents: A Longitudinal Single-Practitioner Multi-Agent Field Study and Controlled Multi-Repository Agent Ablation},
  author        = {Jin, Wenhui and Sun, Wutong},
  year          = {2026},
  eprint        = {2612.31933},
  archivePrefix = {arXiv},
  primaryClass  = {cs.SE},
  url           = {https://arxiv.org/abs/2612.31933}
}
```
