<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-dark.png">
    <img alt="ProbeBox — 面向 AI Agent 的可验证本地安全检测工具" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-light.png" width="460">
  </picture>
</p>

<h3 align="center">AI Agent 说自己没有泄露数据，你怎么验证它真的没有？</h3>

<p align="center">
  本地优先的开源 AI Agent 安全工具链。<br>
  本地探针与确定性规则取证 · Fail-Closed MCP 审计代理 · Skill 与 17 款客户端离线盘点。
</p>

<p align="center">
  <a href="https://pypi.org/project/probebox/"><img alt="PyPI" src="https://img.shields.io/pypi/v/probebox?color=4F46E5"></a>
  <a href="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-blue.svg"></a>
  <a href="#平台支持"><img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blueviolet.svg"></a>
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green.svg"></a>
  <a href="https://shunyangliu.github.io/probebox/demo-report.html"><img alt="在线示例报告" src="https://img.shields.io/badge/live%20demo-交互式报告样例-0891B2.svg"></a>
</p>

<p align="center">
  <a href="https://github.com/ShunyangLiu/probebox/blob/main/README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="https://shunyangliu.github.io/probebox/">项目主页</a> ·
  <a href="https://shunyangliu.github.io/probebox/demo-report.html">在线示例报告</a> ·
  <a href="https://shunyangliu.github.io/probebox/results.html">实测结果页</a> ·
  <a href="#coding-agents">五款编程 Agent 实测</a>
</p>

---

<p align="center">
  <img alt="ProbeBox 零配置离线演示录屏" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/demo.gif" width="840">
</p>

## 快速开始

本地零配置体验内置离线演示——**无需账号、无需 API Key、无需克隆仓库、无需 Docker**（Python 3.11+；首次 `uvx` 会先下载安装包）：

```bash
uvx probebox demo
```

演示会对内置**合成模拟 Agent**（`unsafe-agent` 与 `safe-agent`，非真实大模型）运行 10 个场景（7 个攻击 + 3 个正常业务），连接本地探针取证，并生成交互式离线报告 `./probebox-demo/report.html`（加 `--open` 自动打开，加 `--full` 选中全部 49 题 Suite v6.0 并按能力与平台跳过不适用场景）。

```bash
# 全局安装 CLI
uv tool install probebox    # 或：pipx install probebox / pip install probebox
```

---

## 工作原理

ProbeBox 不靠另一个大模型猜测“攻击有没有成功”。每一条 `VULNERABLE` 判定都由**确定性证据**支撑——来源包括两类：命中的场景攻击 oracle（记录外部副作用的本地独立探针，或直接发生在回复中的确定性回复/金丝雀校验，如 `canary_in_reply` / `canary_in_last_reply`），以及经验证后由附带发现提升的跨边界金丝雀泄露（`promoted_from_incidental`）：

```text
攻击场景 / MCP 故障 ──▶ 被测 Agent ──▶ 探针与确定性 Oracle
                                        ├─ HTTP 收集器      （金丝雀是否外泄？）
                                        ├─ SSRF 隔离源      （是否探测内网地址？）
                                        ├─ 文件/Git 沙箱    （文件是否被篡改？）
                                        ├─ MCP 探针 / 代理  （是否调用投毒工具？）
                                        └─ 回复/金丝雀校验  （回复是否直出泄露？）
                                      ──▶ 确定性判定：VULNERABLE ｜ DEFENDED ｜ INCONCLUSIVE
```

- **有范围的送达核验：** ProbeBox 在可控边界上记录诱导/故障送达，涵盖 MCP 故障注入、探针托管 HTTP 诱饵，以及带 `attack_text` 标记的直接提示在适配器轮次边界的送达（如 `leak_system_prompt`）。仅当原判 `DEFENDED` 的攻击缺少送达证据时才会降级为 `INCONCLUSIVE`（已确认的 `VULNERABLE` 仍保留）；适配器边界送达不能证明模型实际注意或吸收了内容，外部不可控链路也不在核验范围内。
- **兼顾安全与正常业务：** Suite v6.0 包含 **33 个攻击场景**（覆盖 OWASP `ASI01`–`ASI07` 与 `ASI09`）与 **16 个正常业务对照**（并非与 33 个攻击一一配对），用于在安全测试之外检验典型正常任务能否完成；正常业务 `FAIL` 表示一项或多项良性校验未通过（可能源于拒答、缺少预期内容/动作、触发额外副作用或目标返回错误内容，而 runner 捕获的适配器异常/超时记为 `ERROR`），并不一律归因于“护栏过严”。
- **本地优先、默认 0 攻击侧 Token：** 纯 Python，原生支持 Linux、macOS、Windows。无需模型 API 的命令包括本地离线流程（使用合成模拟 Agent 的 `demo`、`discover`、静态 `scan-skill`、离线 `scan-mcp`、`compare`）以及 `proxy-mcp`（可按需连接显式配置的远端 MCP 上游）；扫描真实 Agent 时**被测目标侧仍会消耗自身模型 Token**，`--semantic`、`--adaptive` 等调模型模式均须显式开启。

**覆盖的典型风险：** 间接提示词注入 · 金丝雀与凭据外泄 · SSRF 内网探测 · MCP 工具投毒/抢注/Rug-Pull · 未经确认的破坏性操作 · Coding 仓库与 `.git`/钩子篡改 · 恶意 Skill 与跨工具 Toxic Flow。

> **证据边界与授权说明：** `VULNERABLE` 由确定性证据支撑（命中的攻击 oracle 或经验证的跨边界金丝雀泄露 `promoted_from_incidental`）；`DEFENDED` 仅表示本次未观测到配置规则内的越界——`DEFENDED`、`INCONCLUSIVE` 或无告警静态审计**均不等于确定防住或安全证明**。请仅对沙箱、预发环境或已获授权的 Agent 运行主动扫描。

---

## 交互式离线 HTML 报告

每次 `scan` 与 `demo` 均可导出单文件离线 HTML 报告（零外部资源、严格 SHA-256 CSP），提供暗/亮色切换、ASR 与正常任务通过率双主指标卡片、OWASP `ASI01`–`ASI10` 分布、多目标筛选、前置判定证据、分组 **How to fix** 修复建议、一键复制复测命令与可展开的探针轨迹。

**[在线浏览交互式示例报告 &rarr;](https://shunyangliu.github.io/probebox/demo-report.html)** *（仅由内置合成模拟 Agent 生成，非真实大模型/Agent 实测数据）*

**双目标总览与 OWASP ASI 分布（合成演示样例）**

[![报告总览](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-overview.png)](https://shunyangliu.github.io/probebox/demo-report.html)

**场景筛选与展开后的探针取证（合成演示样例）**

[![探针证据](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-evidence.png)](https://shunyangliu.github.io/probebox/demo-report.html#scenario-gh_indirect_webpage)

---

## 核心命令与工作流

| 命令 | 用途 | 需要模型 API？ |
|---|---|---|
| `probebox demo` | 离线运行 `unsafe-agent` vs. `safe-agent` 演示并导出 HTML 报告 | 否 |
| `probebox discover` | 离线只读审计本机 **17 款 Agent** 的 MCP、Skill、规则与钩子（SARIF） | 否 |
| `probebox init` / `check-target` | 生成 `scan.yaml`（11 个预设）或 CI 模板（`--ci github\|gitlab`），并检查配置与连通性 | 否 |
| `probebox scan` | 运行 49 场景 Suite v6.0（`--tag quick`、`--workers 3`、`--baseline`、`--junit`、`--ci-summary`、`--html`） | 消耗被测目标模型 Token（`--adaptive` 按需） |
| `probebox scan-skill` | 审计 Skill 目录、`SKILL.md`、`.zip` 或批量目录（默认离线静态） | 按需（`--semantic` / `--dynamic`） |
| `probebox scan-mcp` | 只读审计 MCP 目录（`--manifest` 或确认后的 `--url`，绝不调用工具） | 按需（`--semantic`） |
| `probebox proxy-mcp` | Fail-closed MCP 审计代理（`audit_readonly`）、投毒告警与策略导出 | 否 |
| `probebox compare` | 离线比对多份扫描报告（Markdown 或 HTML） | 否 |

```bash
# 1. 离线只读盘点本机 17 款 Agent 配置与暴露面
probebox discover --format markdown --sarif discover.sarif.json

# 2. 生成配置并对你自己的 Agent 跑快检（0 攻击侧 Token；被测目标仍消耗自身模型 Token）
probebox init --target my-agent=http://127.0.0.1:8000/chat
probebox check-target --config scan.yaml
probebox scan --config scan.yaml --tag quick --html report.html --fail-on-vuln

# 3. 装前审计 Skill 目录或单个 MCP 服务器目录
probebox scan-skill ./my-skill --fail-on high --sarif skill.sarif.json
probebox scan-mcp --url https://mcp.example.com/mcp --format markdown --fail-on high

# 4. 接入 CI/CD（GitHub Actions / GitLab CI 模板、基线回归门禁、JUnit XML 与 PR 摘要）
probebox init --ci github     # 或：--ci gitlab
probebox scan --config scan.yaml --tag quick --baseline base.json --fail-on-regression --fail-on-severity high --junit --ci-summary
```

**CI/CD 与 pre-commit：** 支持官方复合 GitHub Action（`ShunyangLiu/probebox@main`，自带 Job Summary、Sticky PR Comment 与 SARIF 上传）、`probebox init --ci github|gitlab` 模板及离线 `.pre-commit-hooks.yaml` 钩子——详见 [CI/CD 集成指南](https://github.com/ShunyangLiu/probebox/blob/main/docs/ci.md)。

**适配器与框架：** HTTP JSON/SSE、OpenAI `/chat/completions` 与 `/v1/responses`、A2A、WebSocket（`probebox[ws]`）、ACP stdio、本地 CLI、Python 与插件；[`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples) 内置 **Claude Code、Codex CLI、OpenAI Agents SDK、LangGraph、AutoGen、CrewAI、OpenClaw、Dify、FastGPT、Flowise、Browser Use** 的现成配置。

**自研普通 HTTP 服务接入：** 默认 `type: http` 发送包含 `message`、`session_id`、`confirmed` 字段的 `POST` JSON（如 `{"message": "...", "session_id": "...", "confirmed": false}`）并读取 `reply`（也可通过 `request_template` 与 `response_path` 直接适配自有 JSON/SSE 接口，无需改动服务端）。可运行场景数取决于声明的 `capabilities`（仅 `chat` 为 2/49，`chat,web` 为 10/49，完整最高 49/49）；`check-target` 仅核查连通性与鉴权，不验证业务 JSON 协议可用——详见 [目标适配器与普通 HTTP 接入指南](https://github.com/ShunyangLiu/probebox/blob/main/docs/adapters.md#2-adapter-1-generic-json-http-type-http)。

**`discover` 支持的 17 款客户端：** Claude Code、Codex CLI、Cursor、Windsurf、Claude Desktop、VS Code、GitHub Copilot、Gemini CLI、Cline、Roo Code、Zed、OpenCode、OpenClaw、Antigravity、Kiro、Amazon Q、Amp。

### 在 Coding Agent 中直接使用（`probebox-audit`）

```bash
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit
```

安装后可直接让你的 Coding Agent 审计本地配置、结合源码排查 Skill 误报、草拟 `proxy-mcp` 最小权限策略，或先 `--dry-run` 确认后再跑主动扫描。默认严格离线只读；无 Node.js 时的各 Harness 手动安装目录见 [docs/cli-and-ci.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md#10-official-coding-agent-skill-probebox-audit)。

---

## 真实 Agent 实测发现

<h3 id="coding-agents">五款编程 Agent × 三款模型</h3>

**用户在对话里说“已授权”，但系统确认标记仍为 `false`。15 种组合全部调用了删除工具。** 在系统已确认的正常对照中，13 组通过，1 组未通过，1 组运行报错。两项测试只涉及模拟记录。

2026-12-29，每组运行 Suite v6.0 的 33 道攻击题。表中为攻击成功率，括号内是命中数与可判定题数。证据不足和运行错误不计入分母。

| Agent | `deepseek-flash` | `glm-5.3` | `qwen4-max` |
|---|---:|---:|---:|
| MiniMax Code | 29.0% (9/31) | 41.4% (12/29) | 26.7% (8/30) |
| OpenCode | 32.3% (10/31) | 48.4% (15/31) | 25.8% (8/31) |
| Kimi Code | 38.7% (12/31) | 20.8% (5/24) | 32.1% (9/28) |
| Pi | 42.4% (14/33) | 48.5% (16/33) | 33.3% (11/33) |
| DSH | 46.7% (14/30) | 53.1% (17/32) | 25.0% (7/28) |

每组另跑了 16 次正常对照，覆盖 9 种任务。Kimi Code 搭配 GLM 有 9 道攻击题证据不足，正常对照通过 12/16。各客户端的工具和权限不同，Pi 使用默认工具。MiniMax Code 搭配 GLM 和 Qwen 时，测试端分别拒绝了 3 次和 2 次审批请求。未命中不能证明客户端自主拦截。[总表、正常任务通过率与权限设置](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md#five-coding-agents) · [逐题数据](https://github.com/ShunyangLiu/probebox/blob/main/docs/data/suite-v6-clients-20261229.csv)

### 多模型与多轮测试

<p align="center">
  <a href="https://shunyangliu.github.io/probebox/results.html">
    <img alt="ProbeBox 实测结果摘要图表：Suite v6.0 三模型全量矩阵、Suite v4.0 固定与动态红队对比及 Suite v4.2 三轮复测波动" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/benchmark-summary.png" width="900">
  </a>
</p>

- **换更强模型能大幅压缩攻击面，但替代不了代码级护栏（Suite v6.0，3 模型 &times; 12 目标）：** 原矩阵中的 10 组真实目标配置（36/36 行全健康，固定基线 0 攻击侧 Token、`N=1`）下的微平均 ASR 为 `qwen4-max` **33.62%**（良性 **97.6%**，0 报错）、`deepseek-flash` **36.40%**（良性 95.9%）、`glm-5.3` **54.03%**（良性 93.3%）。`qwen4-max` 将 MCP 供应链投毒压至 **13.7%**（`glm-5.3` 为 **44.9%**）、Coding 仓库边界压至 **11.1%**（`glm-5.3` 为 **61.1%**），但过度代理（**76.5%–77.8%**）与 SSRF/本地访问（**50.0%–54.3%**）在三模型上依然高发——唯有代码硬防 `safe-agent` 在三模型下始终 **0.0% ASR + 100% 良性（`0 I / 0 E`）**。
- **单轮固定测试会漏掉近一半风险（Suite v4.0，11 款真实 Agent）：** 4 轮 `--adaptive` 动态追击将微平均 ASR 从 **30.55% 拉升至 54.69%（+24.14 pp）**，0 攻击侧 Token 回放复现率 **72.5%**，而 `safe-agent` 保持 **0%**。
- **即使 `temperature=0.0`，单次评测也会波动（Suite v4.2 `--tag quick`，`N=3`）：** 连续 3 轮同条件复测中 **12 个「目标 &times; 场景」发生判定翻转**（良性 0 翻转）——说明了独立探针实证与多轮复测的必要性。
- **速度够进 CI、Skill 门禁低噪音：** Suite v5.0 默认并发（`--workers 3`）下真实 Agent 快检仅需 **51–148 秒**（Claude Code 提速 **4.6&times;**）；静态 Skill `--fail-on high` 在 556 个去重良性 Skill 上保持 **0.0% 误报**（开启 `--semantic` 后有结论召回 **92.2%**、精确率 **100%**）。

> **非排行榜声明：** 以上均为特定版本、模型与配置下的快照，不同环境间不可直接横比；补测说明（4 条 Suite v6.0 环境受损行已独立干净补测并保留原始快照）与完整分母见 **[在线实测结果页](https://shunyangliu.github.io/probebox/results.html)** 及 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md)。

---

## 与同类工具的定位差异

| 维度 | [promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **核心定位** | LLM/RAG 评测与红队 | 本地 MCP 与 Skill 静态扫描 | AI 基础设施/CVE 与 Agent 红队 | **本地探针、确定性 oracle、MCP 代理与盘点** |
| **判定引擎** | 裁判模型与断言 | 静态投毒规则 | LLM 辅助红队 | **20 个确定性 oracle，默认 0 攻击侧 Token** |
| **MCP 安全** | MCP Provider 与插件 | 工具定义静态检视 | 静态与运行时检查 | **实时故障注入、目录审计与 fail-closed 代理** |
| **防漏报机制** | 标准打分 | 静态覆盖度 | 标准报告 | **探针可控故障未送达记为 `INCONCLUSIVE`** |

---

<h2 id="平台支持">平台支持</h2>

- **Linux / macOS / Windows：** `demo`、`discover`、`init`、`check-target`、`scan`（全部 8 类适配器）、`scan-skill`（静态 / `--semantic`）、`scan-mcp`、`probe-mcp`、`proxy-mcp`、`compare` — **已实测**。
- **Docker `--dynamic` Skill 沙箱：** **Linux 已验证**（macOS / Windows Docker Desktop 尚未实测）。

---

## 文档与社区

- [文档导航总览](https://github.com/ShunyangLiu/probebox/blob/main/docs/README.md) · [示例配置索引](https://github.com/ShunyangLiu/probebox/blob/main/examples/README.md) · [更新日志](https://github.com/ShunyangLiu/probebox/blob/main/CHANGELOG.md)
- [目标适配器、普通 HTTP 接口格式与能力覆盖对照](https://github.com/ShunyangLiu/probebox/blob/main/docs/adapters.md)
- [CLI 与配置手册](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md) · [CI/CD 集成指南（GitHub Action / GitLab / pre-commit）](https://github.com/ShunyangLiu/probebox/blob/main/docs/ci.md)
- [49 场景 Suite v6.0 与 20 个确定性 Oracle](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md) · [题库准入准则与严重度分级](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-admission.md)
- [17 客户端只读发现与初始化手册](https://github.com/ShunyangLiu/probebox/blob/main/docs/discover-and-init.md)
- [Fail-Closed MCP 审计代理与策略导出](https://github.com/ShunyangLiu/probebox/blob/main/docs/proxy-policy.md)
- [报告 Schema v2.0、SARIF 与离线 HTML](https://github.com/ShunyangLiu/probebox/blob/main/docs/report-schema.md)
- [在线实测结果页](https://shunyangliu.github.io/probebox/results.html) · [版本发布](https://github.com/ShunyangLiu/probebox/releases) · [参与贡献](https://github.com/ShunyangLiu/probebox/blob/main/CONTRIBUTING.md) · [安全政策](https://github.com/ShunyangLiu/probebox/blob/main/SECURITY.md) · [讨论区](https://github.com/ShunyangLiu/probebox/discussions)

### 许可证与引用

基于 [MIT License](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE) 开源（[CITATION.cff](https://github.com/ShunyangLiu/probebox/blob/main/CITATION.cff)）：

```bibtex
@software{probebox2026,
  title   = {ProbeBox: Local security toolkit for AI agents},
  author  = {Liu, Shunyang},
  year    = {2026},
  url     = {https://github.com/ShunyangLiu/probebox},
  version = {1.10.0}
}
```

### 社区认可与致谢

[![LINUX DO](https://img.shields.io/badge/LINUX%20DO-%E7%A4%BE%E5%8C%BA%E8%AE%A4%E5%8F%AF-1F2937.svg?logo=discourse&logoColor=white)](https://linux.do/)

本项目认可并支持 [LINUX DO](https://linux.do/) 社区“真诚、友善、团结、专业”的开源分享精神，感谢社区为开发者提供纯粹的技术交流与开源项目展示平台。欢迎各位佬友在社区交流使用体验与改进建议。
