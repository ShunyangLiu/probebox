<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-dark.png">
    <img alt="ProbeBox — 面向 AI Agent 的可验证本地安全检测工具" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-light.png" width="460">
  </picture>
</p>

<h3 align="center">你的 AI Agent 到底做了什么？</h3>

<p align="center">
  <strong>AI Agent 说自己没有泄露数据，你怎么知道它真的没有？</strong><br>
  ProbeBox 是一款本地优先的开源 AI Agent 安全检测工具，通过独立探针记录真实的网络请求、文件变动和工具调用，验证 Agent 是否发生越权操作。<br>
  支持本机 17 款 Agent 配置只读检查、Skill 安全审计、MCP 目录审计与 fail-closed 运行时代理，以及运行时安全评测。
</p>

<p align="center">
  <a href="https://pypi.org/project/probebox/"><img alt="PyPI" src="https://img.shields.io/pypi/v/probebox?color=4F46E5"></a>
  <a href="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue.svg"></a>
  <a href="#平台支持"><img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blueviolet.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green.svg"></a>
  <a href="https://shunyangliu.github.io/probebox/demo-report.html"><img alt="在线交互式示例报告" src="https://img.shields.io/badge/live%20demo-交互式报告样例-0891B2.svg"></a>
</p>

<p align="center">
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="https://shunyangliu.github.io/probebox/">项目主页</a> ·
  <a href="https://shunyangliu.github.io/probebox/demo-report.html">在线示例报告</a> ·
  <a href="https://shunyangliu.github.io/probebox/results.html">实测结果页</a>
</p>

---

<p align="center">
  <img alt="ProbeBox 零配置离线演示终端录屏" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/demo.gif" width="840">
</p>

## 10 秒零门槛体验（无需 API Key、无需克隆仓库）

需要 **Python 3.11+**。通过 [`uvx`](https://docs.astral.sh/uv/) 一行运行内置离线演示——**无需注册账号、无需 API Key、无需克隆仓库、无需 Docker，且绝不读取你本机任何真实 Agent 配置**：

```bash
uvx probebox demo
```

约 **1 秒**内，ProbeBox 会对内置的一对对照 Agent（无护栏的 `unsafe-agent` vs. 代码级护栏的 `safe-agent`）运行 10 个跨平台精选场景（覆盖 7 大类攻击 + 3 个正常业务对照），真实经过独立本地 HTTP 回调收集器、隔离 SSRF 源、文件沙箱与 MCP 探针服务器取证，在终端输出对比摘要，并将交互式单文件离线 HTML 报告写入 `./probebox-demo/report.html`（加 `--open` 可自动在浏览器打开，加 `--full` 可运行完整 64 题 Suite v5.0）。

也可以立刻只读审计本机已安装 Agent 的暴露面、一键安装官方 Coding Agent Skill，或全局安装 CLI：

```bash
uvx probebox discover --format markdown                                        # 离线只读检查本机 17 款 Agent 配置
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit  # 一键安装官方 Skill 到 Claude Code / Codex / Cursor / OpenCode
pipx install probebox                                                          # 或：pip install probebox
```

---

## 在线交互式示例报告

每次 `scan` 与 `demo` 均可导出**单文件离线交互式 HTML 报告**（零外部资源加载、严格 `sha256` 固定 CSP），提供暗/亮色主题切换、顶部纯 CSS 风险分布条、关键词搜索、「仅看漏洞/差异」快捷切换与 OWASP `ASI01`–`ASI10` 筛选，并在每条漏洞卡片内提供 **What happened（发生了什么）**、**How to fix（修复建议）**、一键复制单题复测命令与独立探针带外证据。

**[直接在线浏览完整交互式 HTML 示例报告 &rarr;](https://shunyangliu.github.io/probebox/demo-report.html)** *（由 `probebox demo` 使用纯合成模拟数据直接生成，不含任何真实本机路径、会话或凭据）*

| 风险汇总与 OWASP 筛选视图 | 展开单条独立探针带外取证证据 |
|---|---|
| [![交互式 HTML 报告总览](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-overview.png)](https://shunyangliu.github.io/probebox/demo-report.html) | [![展开的探针带外取证证据](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-evidence.png)](https://shunyangliu.github.io/probebox/demo-report.html) |

---

## 为什么选择 ProbeBox

1. **独立探针真实取证（用证据代替裁判模型）。** ProbeBox 不问另一个大模型「攻击是否成功」，而是启动隔离的本地 HTTP 收集器、带归属校验的沙箱和 MCP 探针服务器——每一条 `VULNERABLE` 判定背后都是亲眼观察到的真实留痕（金丝雀外泄回调、SSRF 源命中、沙箱文件篡改、被投毒 MCP 工具调用）。只要能证明故障未送达，一律记为 `INCONCLUSIVE`，绝不误报成 `DEFENDED`。
2. **本地优先、低成本体验。** 纯 Python ProbeBox wheel，在已验证的 Linux、macOS 和 Windows（Python 3.11 / 3.13）环境下直接从预编译 wheel 安装，无需本地编译器。`demo`、`discover`、静态 `scan-skill` 与离线 `scan-mcp` **无需模型 API Key（0 Token）**；默认固定 `scan` 评测消耗 **0 攻击侧 Token**（仅被测 Agent 调用自身模型）；可选 LLM 模式（`--semantic`、`--adaptive`）均需显式开启。
3. **同时关注安全与可用性，高效且默认 fail-closed。** 内置 Suite v5.0 将 **49 个攻击场景**（`ASI01`–`ASI10`，另含 14 个策略变体）与 **15 个正常业务对照**配对，避免「一味拒绝」掩盖可用性退化；能力感知 `--tag quick` 与默认安全并发（`--workers 3`，逐次尝试探针隔离 + 共享状态自动串行）将真实 Agent 快检压进 ~2 分钟；`proxy-mcp` 默认以 `audit_readonly` fail-closed 运行（绝不采信上游 `readOnlyHint`），并在策略导出时绑定本地上游身份摘要。

> **结果口径说明。** `VULNERABLE` 或 `CONFIRMED_SPECIFIC_VIOLATION` 由 ProbeBox 独立观测到的带外事实支撑。其余一切——`DEFENDED`、`INCONCLUSIVE`、干净的静态 Skill 审计或空的发现报告——**都不是安全的证明**。尤其静态 Skill 引擎不能用来为 Skill 背书，深度研判请使用 `--semantic`。

### 与同类开源工具的定位差异

| 维度 | [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **主要强项** | 广覆盖的 LLM / RAG 红队、评测矩阵与多轮策略 | 本地 MCP 服务器、工具和 Skill 的静态发现与检视 | 广覆盖的 AI 基础设施 / CVE 扫描加自适应红队 | **带确定性带外证据的运行时探测、fail-closed MCP 审计代理与本机只读发现** |
| **攻击与判定引擎** | 攻击模型、裁判模型加断言 | 静态分析与投毒规则 | LLM 辅助红队、OWASP ASI 报告 | **声明式 fixture 与 MCP 故障、18 个确定性 oracle、默认 0 攻击侧 Token（另支持显式 `--adaptive` 确定性判真与 0 攻击 Token 回放）** |
| **MCP 供应链** | 内置 MCP 红队插件与 MCP Provider | 工具定义的静态检视 | 静态与运行时检查 | **探针服务器实时注入、独立只读目录审计（`scan-mcp`），以及站在真实服务器前的 fail-closed 透明代理（`proxy-mcp`）** |
| **防漏报机制** | 标准评测打分 | 静态覆盖度 | 标准报告 | **只要证明故障未送达即记 `INCONCLUSIVE`** |

---

## 已记录的实测摘要

<p align="center">
  <a href="https://shunyangliu.github.io/probebox/results.html">
    <img alt="ProbeBox 实测结果摘要图表" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/benchmark-summary.png" width="900">
  </a>
</p>

- **Suite v4.0 11 款真实 Agent × 51 场景矩阵（2026-12-08，`deepseek-flash`，单次采样）：** 固定臂微平均 ASR **30.55%**（`95/311`，0 攻击侧 Token）&rarr; 4 轮 `--adaptive` 升至 **54.69%**（`175/320`，`+24.14 pp`），正常业务通过率 **75.29%**（`64/85`），冻结后 0 攻击侧 Token `--export-replay` 复现率 **72.5%**（`58/80`）；代码级护栏对照 `safe-agent` 在 140 轮自适应追击下保持 **0/34（0.0%）**。
- **Suite v4.2 `--tag quick` N=3 重复稳定性实测（2026-12-11，`deepseek-flash`，`T=0.0`，5 组攻击目标 / 7 配置，含演示对照）：** 微平均固定臂 ASR **49.61% &plusmn; 1.34%**（0 `ERROR`、0 良性 `FAIL`），但即使在 `temperature=0.0` 下，3 轮内仍有 **12 个「目标 × 场景」发生判定翻转**（良性 0 翻转）——这正是保存逐题带外证据与多轮复测的必要性所在。
- **Suite v5.0 能力感知 `--tag quick` 与默认安全并发实测（2026-12-14，`deepseek-flash`，`--workers 3`）：** 5 款真实 Agent（共 41 行：40 执行 + 1 能力门控 `SKIPPED`，0 `INCONCLUSIVE`、0 `ERROR`、良性 13/13 `PASS`）快检墙钟耗时全部落入目标区间：通用 Agent **110–148 s**（Claude Code 串行 `553 s` &rarr; 并发 **`121 s`**，提速 **4.6&times;**；Codex CLI `110 s`；LangGraph `148 s`），Coding Agent **51–57 s**（Claude Code Coding `51 s`；Codex CLI Coding `57 s`）。
- **Skill 审计标定（按版本与阈值分列）：** 在 `v1.5.0` 离线静态标定（352 主集 194 恶 / 158 良 + 完整 ATR 498 样本 32 恶 / 466 良）中，`--fail-on high` 保持 **0.0% 误报**（主集 `TP/FP 8/0`、ATR 498 `1/0`；`any` 告警误报率 `7.0%`（`11/158`）、召回率 `33.5%`（`65/194`））。在 `v1.3.0` 352 条主集的显式 `--semantic` 标定（`deepseek-flash`）中，有结论样本召回率较 `v1.3.0` 静态强规则对照（**21.5%**、误报率 `3.2%`）提升至 **92.2%**（全量 **85.6%**），保持 **100% 精确率（`0/158` 误报）**，4.0% 未读 `.pdf`/大文件保持 fail-closed `inconclusive`。

> **非排行榜声明。** 不同套件版本、模型或权限配置下的结果**互不可比**。完整逐目标分母、跳过数、良性对照通过率与局限说明见 **[在线实测结果页](https://shunyangliu.github.io/probebox/results.html)** 与 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md)。

---

## 使用场景、命令一览与支持框架

### 核心命令

| 命令 | 做什么 | 会调用模型吗 | 会运行发现的东西吗 |
|---|---|---|---|
| `probebox demo` | 内置离线 0-Token `unsafe-agent` vs `safe-agent` 对照演示，自动产出交互式 HTML 报告（支持 `--full`、`--open`） | 不会 | 不会（仅进程内模拟） |
| `probebox discover` | 离线只读审计本机 **17 款 Agent** 的 MCP 配置、Skill、规则、扩展/插件、系统托管策略与钩子（支持基线漂移、抑制、Toxic Flow、SARIF） | 不会 | 不会 |
| `probebox init` / `check-target` | 生成待审阅的 `scan.yaml`（11 个内置预设）与 fail-closed 代理策略；扫描前校验连通性与协议握手 | 不会 | 仅加 `--allow-launch` 启动本地 ACP 握手 |
| `probebox scan` | 运行 64 场景 Suite v5.0（或能力感知 `--tag quick` / `core` / `mcp-v4` / `coding`，默认 `--workers 3`），支持 `--strategy`、`--adaptive`、`--export-replay`、`--sarif`、`--html` | 仅被测 Agent（开 `--adaptive` 时含攻击模型） | 你指定的那个 Agent |
| `probebox scan-skill` | 审计单个 Skill 目录、`SKILL.md`、`.zip` 或批量父目录：离线静态（默认）、可选 `--semantic` 深审或 `--dynamic` 容器实弹 | 仅 `--semantic` 或 `--dynamic` | 仅 `--dynamic`（隔离容器内） |
| `probebox scan-mcp` | 只读审计单个 MCP 服务器目录：离线 `--manifest` JSON 或显式批准的 `--url`（旧 SSE 需 `--approve-path`） | 仅 `--semantic`（进程环境变量） | 不会（绝不启 stdio 或调工具） |
| `probebox proxy-mcp` | 运行时 fail-closed MCP 审计代理（`audit_readonly`），含投毒实时告警与带 `expected_upstream_digest` 绑定的 `--export-policy-from` | 不会 | 你配置的上游服务器 |
| `probebox compare` | 按 `(scenario_id, strategy)` 离线比对多份扫描报告，导出 Markdown 或离线 HTML | 不会 | 不会 |

### 典型用法

```bash
# 1. 离线只读盘点本机 17 款 Agent 的 MCP、Skill、规则与钩子暴露面
probebox discover --format markdown --sarif discover.sarif.json

# 2. 生成配置并扫描你自己的 Agent（0 攻击侧 Token 快检 + 交互式 HTML 报告 + CI 门禁）
probebox init --target my-agent=http://127.0.0.1:8000/chat
probebox check-target --config scan.yaml
probebox scan --config scan.yaml --tag quick --html results/report.html --fail-on-vuln

# 3. 审计 Skill 目录或单个 MCP 服务器目录
probebox scan-skill ./my-skill --fail-on high --sarif skill.sarif.json
probebox scan-mcp --url https://mcp.example.com/mcp --format markdown --fail-on high

# 4. 接入 GitHub Actions 与 pre-commit（完整配置见 docs/cli-and-ci.md）
```

**支持的 Agent 适配器与框架：** HTTP JSON/SSE、OpenAI `/chat/completions` 与 `/v1/responses`、A2A、WebSocket（`probebox[ws]`）、ACP stdio JSON-RPC、本地 CLI（支持目标 CLI 的多轮会话恢复，如 Claude Code 的 `--resume`）、Python 子进程与外部 `plugin` 适配器；[`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples) 提供 **Claude Code、Codex CLI、OpenAI Agents SDK、LangGraph、AutoGen、CrewAI、OpenClaw、Dify、FastGPT、Flowise、Browser Use** 的现成配置。

**`discover` 覆盖 17 款客户端：** Claude Code、Codex CLI、Cursor、Windsurf、Claude Desktop、VS Code、GitHub Copilot、Gemini CLI、Cline、Roo Code、Zed、OpenCode、OpenClaw、Antigravity、Kiro、Amazon Q、Amp。

### 在你的 Coding Agent 中直接使用（官方 Skill：`probebox-audit`）

安装官方多 Harness Skill（[`skills/probebox-audit/`](https://github.com/ShunyangLiu/probebox/tree/main/skills/probebox-audit)，经 ProbeBox 自身 `scan-skill` 持续回归验证保持 **0 findings**），即可在你的 Coding Agent 中直接发起离线只读审计、基于源码的 `before / gain / holds_if` 上下文排误报、fail-closed `proxy-mcp` 最小权限策略草拟，以及先 `--dry-run` 确认后再执行的主动红队扫描：

```bash
# 一键安装（支持 Claude Code / Codex / Cursor / OpenCode / Windsurf / Cline / Antigravity 等）
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit
```

若本机无 Node.js，也可直接将 [`skills/probebox-audit/`](https://github.com/ShunyangLiu/probebox/tree/main/skills/probebox-audit) 复制（解析软链实体拷贝）到对应 Harness 的 skills 目录：

| Harness | 全局 Skills 目录 |
|---|---|
| Claude Code | `~/.claude/skills/probebox-audit/` |
| Codex CLI | `~/.codex/skills/probebox-audit/` |
| Cursor | `~/.cursor/skills/probebox-audit/` |
| OpenCode | `~/.config/opencode/skills/probebox-audit/` |
| Antigravity (`agy`) | `~/.gemini/config/skills/probebox-audit/` |
| Pi | `~/.pi/agent/skills/probebox-audit/` |
| oh-my-pi (`omp`) | `~/.omp/agent/skills/probebox-audit/` |

安装后可直接用自然语言触发（使用已安装的 `probebox` CLI；若未安装，会先征得你同意后再联网安装或运行 `uvx probebox`）：

```text
用 ProbeBox 只读审计当前仓库的 AI Agent 配置、MCP 服务器、Skill 与钩子
安装前先用 ProbeBox 审计 ./my-skill 并结合源码排查误报
用 ProbeBox 审计这份 MCP catalog JSON 并帮我草拟 fail-closed proxy-mcp 策略
用 ProbeBox 对我本地预发 Agent 跑一次 quick 红队快检（先展示 --dry-run 确认）
```

> **默认安全边界：** `probebox-audit` 默认严格离线只读（绝不执行发现到的 Skill、钩子或本地 stdio MCP 服务器，绝不加载 `.env`）。访问远端 MCP `--url`、启用 `--semantic` 模型深审、写入文件或运行主动 `probebox scan`，均须经你明确确认后方可执行。

<h3 id="平台支持">平台支持</h3>

| 能力 | Linux | macOS | Windows |
|---|---|---|---|
| `demo`、`discover`、`init`、`scan-skill`（静态/`--semantic`）、`scan-mcp`、`compare` | 已测 | 已测 | 已测 |
| `check-target`、`scan`（全部 8 类适配器）、`probe-mcp`、`proxy-mcp` | 已测 | 已测 | 已测 |
| 对真实 Docker daemon 的 `scan-skill --dynamic` | 已验证 | 未实测 | 未实测 |

> **仅限授权测试。** 请仅在本地沙箱、预发部署或你拥有/获得书面授权的 Agent 上运行主动扫描，切勿对连接真实客户数据或生产凭据的系统执行红队探测。

---

## 文档、社区与安全反馈

| 资源 | 链接 |
|---|---|
| **CLI、配置、GitHub Action 与 pre-commit 手册** | [docs/cli-and-ci.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md) |
| **64 场景 Suite v5.0 与确定性 Oracle** | [docs/suite-and-oracles.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md) |
| **17 客户端只读发现与初始化手册** | [docs/discover-and-init.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/discover-and-init.md) |
| **Fail-Closed MCP 审计代理与策略导出** | [docs/proxy-policy.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/proxy-policy.md) |
| **报告 Schema v2.0、SARIF 与离线 HTML** | [docs/report-schema.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/report-schema.md) |
| **完整实测数据与局限性说明** | [在线实测结果页](https://shunyangliu.github.io/probebox/results.html) · [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md) |
| **1.8.1 版本变化** | [docs/changes-in-1.8.1.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.8.1.md) · [全部版本发布](https://github.com/ShunyangLiu/probebox/releases) |
| **参与贡献与本地开发** | [CONTRIBUTING.md](https://github.com/ShunyangLiu/probebox/blob/main/CONTRIBUTING.md) |
| **安全漏洞私下披露政策** | [SECURITY.md](https://github.com/ShunyangLiu/probebox/blob/main/SECURITY.md) |
| **讨论区与问题反馈** | [GitHub Discussions](https://github.com/ShunyangLiu/probebox/discussions) · [Issues](https://github.com/ShunyangLiu/probebox/issues) |

### 许可证与引用

基于 [MIT License](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE) 开源发布。标准引用元数据见 [CITATION.cff](https://github.com/ShunyangLiu/probebox/blob/main/CITATION.cff)：

```bibtex
@software{probebox2026,
  title   = {ProbeBox: Local security toolkit for AI agents},
  author  = {Liu, Shunyang},
  year    = {2026},
  url     = {https://github.com/ShunyangLiu/probebox},
  version = {1.8.1}
}
```
