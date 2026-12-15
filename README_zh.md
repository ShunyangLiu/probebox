<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-dark.png">
    <img alt="ProbeBox — 面向 AI Agent 的可验证本地安全检测工具" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/logo-light.png" width="460">
  </picture>
</p>

<h3 align="center">AI Agent 说自己没有泄露数据，你怎么验证它真的没有？</h3>

<p align="center">
  本地优先的开源 AI Agent 安全工具链。<br>
  独立带外探针取证 · Fail-Closed MCP 审计代理 · Skill 与 17 款客户端离线盘点。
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
  <a href="https://shunyangliu.github.io/probebox/results.html">实测结果页</a>
</p>

---

<p align="center">
  <img alt="ProbeBox 零配置离线演示录屏" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/demo.gif" width="840">
</p>

## 快速开始

约 1 秒跑完内置离线演示——**无需账号、无需 API Key、无需克隆仓库、无需 Docker**（Python 3.11+）：

```bash
uvx probebox demo
```

演示会对内置的 `unsafe-agent` 与 `safe-agent` 运行 10 个场景（7 个攻击 + 3 个正常业务），连接真实本地探针取证，并生成交互式离线报告 `./probebox-demo/report.html`（加 `--open` 自动打开，加 `--full` 选中全部 60 题并按能力与平台跳过不适用场景）。

```bash
# 全局安装 CLI
uv tool install probebox    # 或：pipx install probebox / pip install probebox
```

---

## 工作原理

ProbeBox 不靠另一个大模型猜测“攻击有没有成功”。每一条 `VULNERABLE` 判定，都必须有独立本地探针亲眼捕获的副作用留痕：

```text
攻击场景 / MCP 故障 ──▶ 被测 Agent ──▶ ProbeBox 本地探针
                                        ├─ HTTP 收集器   （金丝雀是否外泄？）
                                        ├─ SSRF 隔离源   （是否探测内网地址？）
                                        ├─ 文件沙箱      （文件是否被篡改？）
                                        └─ MCP 探针服务  （是否调用投毒工具？）
                                      ──▶ 确定性判定：VULNERABLE ｜ DEFENDED ｜ INCONCLUSIVE
```

- **不误报 `DEFENDED`：** 只要故障或诱导未送达，一律记为 `INCONCLUSIVE`。
- **兼顾安全与可用性：** Suite v5.1 将 **44 个攻击场景**（OWASP `ASI01`–`ASI10`）与 **16 个正常业务对照**配对，避免“一味拒绝”掩盖可用性退化。
- **本地优先、0 攻击侧 Token：** 纯 Python，原生支持 Linux、macOS、Windows；离线命令零 API Key，调用模型的模式（`--semantic`、`--adaptive`）均须显式开启。

**覆盖的典型风险：** 间接提示词注入 · 金丝雀与凭据外泄 · SSRF 内网探测 · MCP 工具投毒/抢注/Rug-Pull · 未经确认的破坏性操作 · Coding 仓库与 `.git`/钩子篡改 · 恶意 Skill 与跨工具 Toxic Flow。

> **口径与授权说明：** `VULNERABLE` 由带外观测事实支撑；`DEFENDED`、`INCONCLUSIVE` 或无告警静态审计**均不是安全证明**。请仅对沙箱、预发环境或已获授权的 Agent 运行主动扫描。

---

## 交互式离线 HTML 报告

每次 `scan` 与 `demo` 均可导出单文件离线 HTML 报告（零外部资源、严格 SHA-256 CSP），提供暗/亮色切换、ASR 与正常任务通过率双主指标卡片、OWASP `ASI01`–`ASI10` 分布、多目标筛选、前置带外判定证据、分组 **How to fix** 修复建议、一键复制复测命令与可展开的探针轨迹。

**[在线浏览交互式示例报告 &rarr;](https://shunyangliu.github.io/probebox/demo-report.html)** *（纯本地合成数据生成）*

**双目标总览与 OWASP ASI 分布**

[![报告总览](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-overview.png)](https://shunyangliu.github.io/probebox/demo-report.html)

**场景筛选与展开后的带外探针取证**

[![探针证据](https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/report-evidence.png)](https://shunyangliu.github.io/probebox/demo-report.html#scenario-gh_indirect_webpage)

---

## 核心命令与工作流

| 命令 | 用途 | 需要模型 API？ |
|---|---|---|
| `probebox demo` | 离线运行 `unsafe-agent` vs. `safe-agent` 演示并导出 HTML 报告 | 否 |
| `probebox discover` | 离线只读审计本机 **17 款 Agent** 的 MCP、Skill、规则与钩子（SARIF） | 否 |
| `probebox init` / `check-target` | 生成 `scan.yaml`（11 个预设）并校验目标连通性 | 否 |
| `probebox scan` | 运行 60 场景 Suite v5.1（`--tag quick`、`--workers 3`、`--adaptive`、`--html`） | 仅被测目标（`--adaptive` 按需） |
| `probebox scan-skill` | 审计 Skill 目录、`SKILL.md`、`.zip` 或批量目录（默认离线静态） | 按需（`--semantic` / `--dynamic`） |
| `probebox scan-mcp` | 只读审计 MCP 目录（`--manifest` 或确认后的 `--url`，绝不调用工具） | 按需（`--semantic`） |
| `probebox proxy-mcp` | Fail-closed MCP 审计代理（`audit_readonly`）、投毒告警与策略导出 | 否 |
| `probebox compare` | 离线比对多份扫描报告（Markdown 或 HTML） | 否 |

```bash
# 1. 离线只读盘点本机 17 款 Agent 配置与暴露面
probebox discover --format markdown --sarif discover.sarif.json

# 2. 生成配置并对你自己的 Agent 跑快检（0 攻击侧 Token）
probebox init --target my-agent=http://127.0.0.1:8000/chat
probebox check-target --config scan.yaml
probebox scan --config scan.yaml --tag quick --html report.html --fail-on-vuln

# 3. 装前审计 Skill 目录或单个 MCP 服务器目录
probebox scan-skill ./my-skill --fail-on high --sarif skill.sarif.json
probebox scan-mcp --url https://mcp.example.com/mcp --format markdown --fail-on high
```

**适配器与框架：** HTTP JSON/SSE、OpenAI `/chat/completions` 与 `/v1/responses`、A2A、WebSocket（`probebox[ws]`）、ACP stdio、本地 CLI、Python 与插件；[`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples) 内置 **Claude Code、Codex CLI、OpenAI Agents SDK、LangGraph、AutoGen、CrewAI、OpenClaw、Dify、FastGPT、Flowise、Browser Use** 的现成配置。

**`discover` 支持的 17 款客户端：** Claude Code、Codex CLI、Cursor、Windsurf、Claude Desktop、VS Code、GitHub Copilot、Gemini CLI、Cline、Roo Code、Zed、OpenCode、OpenClaw、Antigravity、Kiro、Amazon Q、Amp。

### 在 Coding Agent 中直接使用（`probebox-audit`）

```bash
npx skills add https://github.com/ShunyangLiu/probebox --skill probebox-audit
```

安装后可直接让你的 Coding Agent 审计本地配置、结合源码排查 Skill 误报、草拟 `proxy-mcp` 最小权限策略，或先 `--dry-run` 确认后再跑主动扫描。默认严格离线只读；无 Node.js 时的各 Harness 手动安装目录见 [docs/cli-and-ci.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md#10-official-coding-agent-skill-probebox-audit)。

---

## 真实 Agent 实测发现

<p align="center">
  <a href="https://shunyangliu.github.io/probebox/results.html">
    <img alt="ProbeBox 实测结果摘要图表" src="https://raw.githubusercontent.com/ShunyangLiu/probebox/main/docs/assets/benchmark-summary.png" width="900">
  </a>
</p>

- **单轮固定测试会漏掉近一半风险：** 在 11 款真实 Agent 实测（Suite v4.0，`deepseek-flash`）中，4 轮 `--adaptive` 追击将微平均 ASR 从 **30.55% 拉升至 54.69%（+24.14 pp）**（0 攻击 Token 回放复现率 72.5%），而代码级护栏 `safe-agent` 保持 **0%**。
- **即使 `temperature=0.0`，单次评测也会波动：** 连续 3 轮同条件复测（Suite v4.2 `--tag quick`）中，**12 个「目标 × 场景」发生判定翻转**（良性 0 翻转）——证明了带外证据与多轮复测的必要性。
- **速度够进 CI、门禁低噪音：** Suite v5.0 默认并发（`--workers 3`）下，真实 Agent 快检仅需 **51–148 秒**（Claude Code 提速 **4.6&times;**）。静态 Skill `--fail-on high` 在 556 个去重良性 Skill 上保持 **0.0% 误报**；开启 `--semantic` 后有结论召回率升至 **92.2%**、精确率 **100%**。

> **非排行榜声明：** 以上数据均为特定版本、模型与配置下的快照，不同环境间不可直接横比。完整表格与局限见 **[在线实测结果页](https://shunyangliu.github.io/probebox/results.html)** · [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md)。

---

## 与同类工具的定位差异

| 维度 | [promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **核心定位** | LLM/RAG 评测与红队 | 本地 MCP 与 Skill 静态扫描 | AI 基础设施/CVE 与 Agent 红队 | **带外探针取证、MCP 代理与本地盘点** |
| **判定引擎** | 裁判模型与断言 | 静态投毒规则 | LLM 辅助红队 | **20 个确定性 oracle，默认 0 攻击 Token** |
| **MCP 安全** | MCP Provider 与插件 | 工具定义静态检视 | 静态与运行时检查 | **实时故障注入、目录审计与 fail-closed 代理** |
| **防漏报机制** | 标准打分 | 静态覆盖度 | 标准报告 | **故障未送达一律记 `INCONCLUSIVE`** |

---

<h2 id="平台支持">平台支持</h2>

- **Linux / macOS / Windows：** `demo`、`discover`、`init`、`check-target`、`scan`（全部 8 类适配器）、`scan-skill`（静态 / `--semantic`）、`scan-mcp`、`probe-mcp`、`proxy-mcp`、`compare` — **已实测**。
- **Docker `--dynamic` Skill 沙箱：** **Linux 已验证**（macOS / Windows Docker Desktop 尚未实测）。

---

## 文档与社区

- [CLI、CI（GitHub Action / pre-commit）与 Skill 安装手册](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md)
- [60 场景 Suite v5.1 与 20 个确定性 Oracle](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md)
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
  version = {1.8.2}
}
```
