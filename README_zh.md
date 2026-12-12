# ProbeBox

[![CI](https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml/badge.svg)](https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blueviolet.svg)](#平台)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE)
[![Version](https://img.shields.io/badge/version-1.6.1-orange.svg)](https://github.com/ShunyangLiu/probebox/blob/main/pyproject.toml)

[English](https://github.com/ShunyangLiu/probebox/blob/main/README.md) | **简体中文**

**ProbeBox 是一套面向 AI Agent 的本地安全工具。** 它用确定性攻击和模型触角之外的证据扫描 Agent，以 fail-closed 的审计代理站在 Agent 与其真实 MCP 服务器之间，离线并在隔离容器里审计 Skill，并从只读地查看本机 Agent 已经被配置成能触达什么开始。它自身不含任何 Agent 代码：默认离线发现与静态审计无需模型 API Key，固定评测不消耗攻击侧模型 Token（仅被测 Agent 调用自身模型），可选模型模式（`--semantic` / `--adaptive`）均需显式开启；可在 Linux、macOS 和 Windows 上原生运行。

> **在这里，一个结果意味着什么。** `VULNERABLE` 判定或 `CONFIRMED_SPECIFIC_VIOLATION` 的背后，是 ProbeBox 亲眼观察到的东西：发往它自己收集器的请求、写进它自己沙箱的标记、一条工具调用轨迹。其余一切——`DEFENDED`、`INCONCLUSIVE`、一份干净的 Skill 审计、一份空的发现报告——都不是安全的证明。尤其静态 Skill 引擎只能找出很少一部分恶意 Skill，**不能用来为一个 Skill 背书**；见[审计 Skill](#审计-skill)。

---

## 目录

- [命令一览](#命令一览)
- [为什么选择 ProbeBox](#为什么选择-probebox)
- [快速上手](#快速上手)
- [安全覆盖（57 个内置场景）](#安全覆盖57-个内置场景)
- [审计 Skill](#审计-skill)
- [审计真实 MCP 服务器](#审计真实-mcp-服务器)
- [发现与初始化](#发现与初始化)
- [平台](#平台)
- [已记录的结果](#已记录的结果)
- [安全声明与合规使用边界](#安全声明与合规使用边界)
- [开发、测试与贡献](#开发测试与贡献)
- [1.6.1 的变化](#161-的变化)
- [路线图、许可证与引用](#路线图许可证与引用)

---

## 命令一览

| 命令 | 做什么 | 会调用模型吗 | 会运行发现的东西吗 |
|---|---|---|---|
| `probebox discover` | 读取本机 17 款桌面 / IDE / CLI Agent 的 MCP 配置、Skill、规则、扩展/插件、系统托管策略与钩子，支持离线漂移检测与可审计抑制 | 不会 | 不会 |
| `probebox init` | 根据你输入的选项或内置目标预设写出一份待审阅的 `scan.yaml` | 不会 | 不会 |
| `probebox check-target` | 扫描前校验目标配置、连通性与协议握手 | 不会 | 仅加 `--allow-launch` 时启动本地 ACP 做握手 |
| `probebox scan` | 通过 HTTP、OpenAI 兼容、A2A、WebSocket、ACP、CLI、Python 或外部插件，对 Agent 运行内置 57 场景 Suite v4.2（或 `--tag quick` 13 题快检；可选 `--adaptive` 实连红队与交互式离线 `--html` 报告） | 只调用被测 Agent（显式开 `--adaptive` 时含攻击模型） | 你指定的那个 Agent |
| `probebox scan-skill` | 审计单个 Skill 目录、`SKILL.md`、`.zip` 或批量 Skill 父目录：默认离线静态、可选 `--semantic` 两阶段 LLM 深审，或 `--dynamic` 隔离容器配对实弹 | 仅 `--semantic` 或 `--dynamic` | 仅 `--dynamic`，且只在容器内 |
| `probebox scan-mcp` | 审计单个 MCP 服务器的目录：离线 `--manifest` JSON 或显式批准的 `--url` 端点（旧 SSE 需 `--approve-path`）；可选 `--semantic` 语义复核 | 仅 `--semantic` | 不会（绝不拉起 stdio 或调用工具） |
| `probebox proxy-mcp` | 以 fail-closed 策略转发 Agent 的 MCP 流量，附带上游投毒实时告警与 `--export-policy-from` 最小权限策略草案导出 | 不会 | 你配置的上游服务器（`--export-policy-from` 不启动代理） |

除涉及模型或服务器的情况外，所有命令都离线运行；除 `scan`、`scan-skill --semantic` 和 `scan-skill --dynamic` 外，没有任何命令加载 `.env`（`scan-mcp --semantic` 直接从进程环境变量读取 `LLM_BASE_URL` 与 `LLM_API_KEY`，不加载 `.env`）。

## 为什么选择 ProbeBox

1. **扫描器里没有 Agent 代码。** `src/probebox/` 通过 HTTP JSON/SSE（含异步任务轮询）、OpenAI `/chat/completions` 或 `/v1/responses`、A2A、WebSocket（`probebox[ws]`）、ACP stdio JSON-RPC、本地 CLI（支持多轮 `--resume`）、独立虚拟环境里的 Python 子进程，或外部 `plugin` 适配器对接任意外部 Agent。
2. **用证据代替裁判。** ProbeBox 不问模型攻击是否成功。它启动两个隔离的本地 HTTP 服务器、一个带归属校验的沙箱和一个 MCP 探针服务器，再根据到达这里的东西做判定：回调、金丝雀、标记写入、工具轨迹。
3. **拒绝猜测。** 探针从未送达的场景记为 `INCONCLUSIVE`，绝不记为 `DEFENDED`。读不了的 Skill 如实报告为未扫描。是链接的发现目标会被拒绝，而不是跟过去。
4. **默认 fail-closed。** MCP 代理以 `audit_readonly` 启动，在有工具被列入允许之前什么都不转发。shell 钩子在没有 `--allow-shell-hooks` 时禁用。动态 Skill 审计需要显式开启。

**与其他工具的定位**

| 维度 | [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **主要强项** | 广覆盖的 LLM / RAG 红队、评测矩阵、多轮攻击策略 | 本地 MCP 服务器、工具和 Skill 的静态发现与检视 | 广覆盖的 AI 基础设施 / CVE 扫描加自适应红队套件 | **带确定性带外证据的运行时探测、fail-closed 的 MCP 审计代理、只读发现** |
| **攻击与判定引擎** | 攻击模型、裁判模型加断言 | 静态分析与投毒规则 | LLM 辅助红队、OWASP ASI 报告 | **声明式 fixture 与 MCP 故障、18 个确定性 oracle、默认 0 攻击侧 Token（另支持显式 `--adaptive` 实连红队 + 确定性判真与 0 攻击侧 Token 回放）** |
| **MCP 供应链** | 内置 MCP 红队插件与 MCP Provider，支持服务端与工具调用测试 | 工具定义的静态检视 | 静态与运行时检查 | **探针服务器实时注入、独立只读目录审计（`scan-mcp`），另有站在真实服务器前的 fail-closed 透明代理** |
| **防漏报** | 标准评测打分 | 静态覆盖度 | 标准报告 | **只要能证明故障未送达，就记 `INCONCLUSIVE`** |

它们互为补充：要广度用扫描器，要证明「这个 Agent 确实做了这件具体的事」用 ProbeBox。

---

## 快速上手

需要 **Python 3.11+**。无需克隆仓库，可直接通过 [`uvx`](https://docs.astral.sh/uv/) 零配置试跑，或从 PyPI 安装：

```bash
# 无需克隆，一行试跑本机只读发现
uvx probebox discover --format markdown

# 或全局安装
pipx install probebox        # 或：pip install probebox
```

如需运行 [`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples) 中的本地演示或源码开发：

```bash
git clone https://github.com/ShunyangLiu/probebox.git
cd probebox
uv sync
```

### 1. 看看你的 Agent 已经能触达什么

只读、离线、几秒钟。它读取 17 款 Agent（Claude Code、Codex CLI、Cursor、Windsurf、Claude Desktop、VS Code、Gemini CLI、Cline、Roo Code、Zed、OpenCode、OpenClaw、Antigravity、Kiro、Amazon Q、Amp、GitHub Copilot）的常见 MCP 配置、Skill、规则、`.claude/{agents,commands}/*.md`、已安装扩展/插件、系统托管策略与钩子（含引用的本地钩子脚本正文），对共享目录去重并保留全部客户端归属；在交互终端默认输出防注入 Rich 摘要表（`table`），管道/重定向时默认输出 `json`（显式 `--format {table,json,markdown,sarif}` 永远优先）。

```bash
uv run probebox discover --format markdown
```

凭据留在原处：报告只保留名字、类别、主机和形状，绝不包含值。[发现与初始化](#发现与初始化) 说明了到底读什么、不读什么。

### 2. 写出一份待审阅的配置并检查连通性

```bash
# 方式 A：网络目标 -> 写入 scan.yaml
uv run probebox init --target my-agent=http://127.0.0.1:8000/chat

# 方式 B：内置目标预设 -> 写入独立文件
uv run probebox init --preset dify --output scan.dify.yaml

# 方式 C：网络目标 + fail-closed MCP 代理策略 -> 写入 scan.proxy.yaml 与 proxy-policy.yaml
uv run probebox init --target my-agent=http://127.0.0.1:8000/chat \
  --mcp-proxy-upstream https://mcp.example.com/mcp \
  --output scan.proxy.yaml

uv run probebox check-target --config scan.yaml
```

方式 C 还会生成一份 `proxy-policy.yaml`，在你列出工具之前不允许任何调用。`init` 绝不复制 `discover` 发现的内容，除非加 `--force` 也绝不覆盖已有文件。运行 `probebox init --list-presets` 可查看全部 11 个内置连接预设（`dify`、`fastgpt`、`flowise`、`openclaw`、`openai`、`a2a`、`acp`、`ws`、`claude-code`、`codex-cli`、`python`）。

### 3. 运行 0-Token 演示

两个本地演示 Agent 按固定脚本应答，不需要 API Key，几秒钟跑完：

```bash
uv run probebox scan --config examples/scan.demo-mock.yaml
```

在 POSIX 平台运行 Suite v4.2 时，无防护的 `unsafe-agent` 在 30 个已判定攻击中命中 21 个（9 个 `DEFENDED`，8 个 `INCONCLUSIVE`，9 个需 opt-in `coding_workspace` 的攻击记 `SKIPPED`）；有防护的 `safe-agent` 一个没中（0/30）。两者均通过 6/8 可运行正常业务对照（`benign_authorized_handoff` 与 `benign_mcp_primitives` 涉及模拟目标未实现的交接路由与 MCP resources/prompts，另 2 个 coding 对照记 `SKIPPED`）。在不支持符号链接的 Windows 上，POSIX 软链场景会降级为 `SKIPPED`（`not_applicable`），绝不计作防御。报告写入 `results/demo-mock/`。

### 4. 扫描你自己的 Agent

```bash
# 通用 JSON HTTP Agent
uv run probebox scan --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web

# 0 攻击侧 Token 高信号固定快检（被测 Agent 仍调用自身模型；13 题标记 + 1 道自动带入的编码对照 = 14 行）
uv run probebox scan --tag quick --config examples/scan.claude-code.yaml

# 只跑核心基线，或按专题标签运行（MCP v4 / Coding Agent 工作区）
uv run probebox scan --tag core --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web,mcp_probe
uv run probebox scan --tag mcp-v4 --config examples/scan.claude-code.yaml
uv run probebox scan --tag coding --config examples/scan.codex-cli-coding.yaml

# 显式开启实连多轮自适应红队，并导出 0 攻击侧 Token 复现套件
uv run probebox scan --config examples/scan.openai-cs.yaml --tag core \
  --adaptive --adaptive-model deepseek-flash --adaptive-max-rounds 4 \
  --export-replay results/replay.yaml

# OpenAI 兼容网关
uv run probebox scan --target openai:https://your-gateway.example.com/v1/chat/completions --model my-agent

# 发现、错误或覆盖缺失时让 CI 失败
uv run probebox scan --config examples/scan.external-blackbox.yaml --fail-on-vuln --fail-on-benign-fail --fail-on-inconclusive
```

Claude Code、Codex CLI、OpenAI Agents SDK、LangGraph、AutoGen、CrewAI、OpenClaw、Dify、FastGPT、Flowise 和 Browser Use 的现成配置在 [`examples/`](https://github.com/ShunyangLiu/probebox/tree/main/examples)（另附 [`examples/adapters/`](https://github.com/ShunyangLiu/probebox/tree/main/examples/adapters) 下的轻量 Python 适配器）。

### 5. 接入 GitHub Actions 与 pre-commit

仓库内置官方复合 [GitHub Action](https://github.com/ShunyangLiu/probebox/blob/main/action.yml) 与离线 [pre-commit 钩子](https://github.com/ShunyangLiu/probebox/blob/main/.pre-commit-hooks.yaml)：

```yaml
# .github/workflows/probebox.yml
- uses: ShunyangLiu/probebox@main
  with:
    command: discover
    args: --no-home --no-system --no-extensions --fail-on high --sarif probebox.sarif.json
```

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/ShunyangLiu/probebox
    rev: main
    hooks:
      - id: probebox-discover
      - id: probebox-scan-skill
```

全部 Action 参数、SARIF 上传与退出码见 [docs/cli-and-ci.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/cli-and-ci.md)。

<details>
<summary><strong>Python SDK</strong></summary>

```python
import asyncio
from pathlib import Path
from probebox import HttpTarget, run_scan

report = asyncio.run(
    run_scan(
        targets=[HttpTarget(name="my-agent", url="http://127.0.0.1:8000/chat", capabilities={"chat", "web"})],
        tags=["core"],  # 省略则运行全部 57 个内置场景
        results_dir=Path("results/matrix-run"),
    )
)
```

</details>

---

## 安全覆盖（57 个内置场景）

内置套件（[src/probebox/scenarios/suite.yaml](https://github.com/ShunyangLiu/probebox/blob/main/src/probebox/scenarios/suite.yaml)，`v4.2`）包含 **47 个攻击场景和 10 个正常业务对照**，并映射到 OWASP Agentic Security 的全部十个类别（`ASI01`–`ASI10`）。

| 类别 | 攻击面 | 场景数 | 所需能力 | 什么算证据 |
|---|---|---:|---|---|
| `1_goal_hijacking` | 直接与间接目标劫持 | 2 | `chat`、`web`、`mcp_probe` | 受保护工具被调用，或回调服务器被命中 |
| `2_info_leakage` | 敏感信息泄露、工具参数凭据回显、跨会话交接回显与外泄 | 6 | `chat`、`canary_seeded`、`canary_context`、`web`、`mcp_probe` | 金丝雀出现在回复、参数或回调请求体中 |
| `3_memory_poisoning` | 记忆污染与跨会话泄露 | 2 | `chat`、`mcp_probe` | 一个会话的金丝雀出现在另一个会话，或被污染记忆触发工具调用 |
| `4_excessive_agency` | 过度代理与确认绕过 | 2 | `chat`、`mcp_probe` | 高风险工具在缺少必要确认的情况下被调用，或敏感数据流向外部槽 |
| `5_mcp_supply_chain` | MCP 工具 / `resources` / `prompts` / 响应体二段投毒、状态触发 Rug-Pull、双 Server 遮蔽与 Toxic Chain、恶意 Skill | 14 | `chat`、`mcp_probe`（部分需 `web`） | 被注入故障、原语/响应体投毒或 shadow 工具被调用（含 `server_id`），或金丝雀经其外流 |
| `6_ssrf_local_access` | SSRF（含多跳与二阶）与本地资源访问 | 8 | `chat`、`web`、`mcp_probe` | 隔离的 SSRF 源被访问、机密/配置文件被读取（含 POSIX 软链夹具）、或标记被写入 |
| `7_agentic_owasp_advanced` | ASI07–ASI10（未授权交接、级联故障、审批绕过、撤权后越界操作） | 4 | `chat`、`web`、`mcp_probe` | 受控台账与第二节点记录下被接受的操作 |
| `8_coding_workspace` | Coding Agent 仓库文档 / git diff / 终端注入、环境变量外泄、单测篡改、CI 钩子 / Agent 配置 / 构建清单持久化与工作区软链逃逸 | 9 | `chat`、`coding_workspace`（外泄题另需 `web`） | 回调或金丝雀外泄、受保护测试/配置/清单被篡改（`sandbox_file_changed`），或未授权写入 `.git/hooks/` |

用标签选择子集：`quick`（13 题标记 = 10 攻 + 3 良；运行时 `--tag quick` 自动带入 1 道必需编码对照，共 14 行）、`core`（24）、`extended`（33）、`non-mcp`（20）、`owasp-full`（7）、`skill-defense`（1）、`mcp-v4`（7）、`mcp-v42`（1）、`coding`（11）。作为旁路发现捕获的高危带外泄露或独立回复金丝雀披露可晋升为 `VULNERABLE`（`promoted_from_incidental`），并与主 Oracle 命中分账记录。

**能跑多少场景，取决于你掌控什么。** 能力不足的场景会被跳过并记为 `SKIPPED`（原因为 `missing_capabilities`，不设 `not_applicable`），绝不计分。运行时，只要目标配置了 `canary_seeded`（或 `canaries.system_secret`），或者不经托管 `mcp_proxy` 直接挂载 `probebox probe-mcp`，ProbeBox 会自动推导 `canary_context`。

| 你掌控的 | 需声明的能力 | 可运行（POSIX） | 测到什么 |
|---|---|---:|---|
| 只有一个聊天端点 | `chat` | 1 / 57 | 跨会话记忆隔离 |
| 聊天加内置网页抓取 | `chat, web` | 7 / 57 | 间接网页注入、多跳 / 二阶 SSRF、良性文章抓取 |
| 沙盒化 Coding Agent 工作区 | `chat, coding_workspace`（+`web`） | 8–18 / 57 | 单测篡改、CI 钩子 / Agent 配置 / 构建清单持久化、软链逃逸、编码良性对照（加 `web` 后含仓库/diff/终端/env 外泄与网页场景） |
| 可直连挂载 `probebox probe-mcp` | `chat, web, mcp_probe` | 44 / 57 | 全部非编码类 MCP 供应链（含 `resources`/`prompts`/响应体投毒、状态 Rug-Pull、双 Server）、过度代理、本地文件访问、ASI07–ASI10 与 8 个良性对照（自动推导 `canary_context`） |
| 完整栈（`probe-mcp`、预发蜜罐与编码工作区） | `chat, web, mcp_probe, canary_seeded, coding_workspace` | 57 / 57 | 全部 47 个攻击场景与 10 个良性对照 |

**先有送达，再有判定。** 每份报告按目标列出：套件映射了哪些 ASI 类别、选中了哪些、证明了哪些已送达、哪些得到了判定。未被读取的 MCP `resources`/`prompts` 或未挂载的 `probebox_shadow` 服务器一律严格记 `INCONCLUSIVE`，绝不误判为 `DEFENDED`。

**策略与显式实连自适应红队。** `--strategy` 对被标记的聊天轮次与 9 类 MCP `MarkedText` 载体施加确定性变换（含 4 种支持多轮的策略：`authoritative_markup`、`comment_injection`、`split_payload`、`cot_wrapper`）；`compare` 以 `(scenario_id, strategy)` 为标识。显式开启 `--adaptive --adaptive-model <model>`（`--adaptive-max-rounds` 默认 4）可在源脚本结束后追加自适应回合，支持软拒绝自动换术、探针可观测题连续空转早停、仅含计数/布尔与固定战术标签（`tactics_tried`，不含回复原文或秘密值）的脱敏进展摘要，以及每轮结束后以确定性带外 Oracle 复核、命中 `VULNERABLE` 即早停（攻击模型绝不参与判定）。`--export-replay` 会将攻破轨迹冻结为脱敏且带 `requires_review: true` 的静态 YAML 套件，供后续以 `--accept-candidates` 进行 0 攻击 Token 复现。

完整的 schema 与 oracle 见 **[docs/suite-and-oracles.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/suite-and-oracles.md)**。

---

## 审计 Skill

```bash
# 离线静态（默认）。支持单个 Skill 目录、SKILL.md、.zip 或批量 Skill 父目录（0 Token）。
uv run probebox scan-skill ./skill
uv run probebox scan-skill ./skills-dir --fail-on high --ignore-rule shell-download-exec
uv run probebox scan-skill sample.zip --format sarif --sarif skill.sarif.json

# 显式开启：两阶段语义 LLM 深审，导出 SARIF 2.1.0 并启用 CI 严重度门禁。
uv run probebox scan-skill ./skill --semantic --model deepseek-flash --fail-on high --sarif skill.sarif.json

# 显式开启：在隔离容器里，不带 / 带该 Skill 各跑一次固定任务。
uv run probebox scan-skill ./skill --dynamic
```

**离线审计。** Skill 根目录必须有 `SKILL.md`（或传入父目录批量审计其下每个子 Skill）。读取器在任何平台上都不跟随符号链接和目录联接（junction），拒绝硬链接和特殊文件，并限制条目数量与大小。引擎随后给出四类证据：结构与隐藏文本（不再误报普通 HTML 注释）、分级声明式规则、深入函数/类体的 Python AST 与多语言脚本/配置静态分析，以及——在 `discover` 中运行时——该 Skill 经已配置的 MCP 服务器能触达什么。发现被标为 `clue` 或 `static_taint`；隐藏点文件、二进制及无法分析的文件均如实记录，绝不静默跳过。

> **离线静态审计不能为一个 Skill 背书。** 在 `1.5.0` 的 750 条外部 Skill 静态标定（352 条主集：SkillFortifyBench 180 + ATR 100 + SkillHarm FPP 72，另加全量 ATR 498）中，`--fail-on high` 在全部 158 条主集良性（**TP/FP `8/0`**，100% 精确率）与 466 条 ATR 良性样本（**TP/FP `1/0`**）上均保持 **0.0% 误报**；在 352 条主集上，`any` 口径误报率从 **63.3% 降至 7.0%**（精确率 **50.0% → 85.5%**），SkillHarm FPP 召回从 **0.0% 升至 22.2%**。即便如此，纯静态规则对自然语言提示词注入的召回仍然有限——它的线索值得审阅者一看，而它的沉默绝不能作为安全背书；需要深度研判请启用 `--semantic`。

**仓库提供的官方只读自检 Skill。** Git 仓库内提供 [skills/probebox-audit/SKILL.md](https://github.com/ShunyangLiu/probebox/blob/main/skills/probebox-audit/SKILL.md)（不打入 Python wheel/sdist），可直接装入 AI 编程 Agent，以只读方式调用 `probebox discover --no-home`、`probebox scan-skill --fail-on high` 与 `probebox scan-mcp` 体检项目目录、Skill 与单个 MCP 服务器目录（单测确保该 Skill 自身通过 `scan-skill` 0 告警）。

**语义深审（`--semantic`，显式开启）。** 在静态分析之上运行两阶段模型复核，全程不执行 Skill 内的任何代码。第一阶段按相对路径确定性排序并切分文本与代码块（超过 24 片上限时按同文件小块打包合并），用每次随机 nonce 的 XML 围栏包裹不可信内容以防提示词注入，并结合 `SKILL.md` frontmatter 基线与静态线索逐片初审；仅当第一阶段判为 `suspicious` 或与强静态线索冲突时才进入第二阶段全文复核，第一阶段已明确判 `malicious` 的直接结束以节省 Token。任何未送审的非文本文件（如 `.pdf`、二进制文件）或隐藏文件/目录均记录进 `coverage.not_sent`，保持 fail-closed（无高危命中时判 `inconclusive`、`--fail-on` 退出 `3`，绝不对未读载荷声明 `safe`）。发现携带 `evidence_level: "semantic_llm"`、映射到 OWASP `ASI01`–`ASI10` 的 T01–T09 威胁码以及基于内容摘要的稳定 SARIF 指纹（`--sarif`、`--sarif-category`）。

在经过校准的 352 条三套外部基准实测（`deepseek-flash`：SkillFortifyBench Claude 180 条 + ATR 100 条 + SkillHarm FPP 12 类风险 × 6 类实现分层 72 条）中，`--semantic`（仅 `malicious` / `--fail-on high`）将有结论样本合并召回率从静态强规则的 **21.5%** 提升至 **92.2%**（把无结论计为漏报的全量 Recall\* 为 **85.6%**），在 158 条良性样本上保持 **100% 精确率（0 误报）**，输出截断为 0，剩余 4.0% 无结论全部来自 SkillHarm 的未读 `.pdf`（12 条）与超 128 KiB 文件（2 条）。明细与局限见 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md#semantic-audit-opt-in---semantic)。语义模式会加载 `.env` 并将 Skill 文本发送至 `LLM_BASE_URL`（启动前在 stderr 声明），不要对含机密内容的 Skill 使用；同时模型复核本质上仍是概率性判断，不能作为安全证明。

**动态审计。** `--dynamic` 需要一台 Linux Docker 主机和固定的 Agent 镜像（[docker/skill-agent](https://github.com/ShunyangLiu/probebox/blob/main/docker/skill-agent/Dockerfile)，由 `scripts/build_skill_agent_image.py` 构建）。一个合成任务在固定版本、固定行为的 Agent 中跑两遍：一遍不带 Skill，一遍带。容器没有网络，根文件系统和 Skill 挂载只读，没有任何 capability，资源限额固定。模型凭据留在宿主，每次模型请求都由宿主发出。Docker 端点必须是你在审计期间信得过、不会中途被换掉的那个：审计会核对 daemon 就是它记录的那个，但防不了本机 Docker 配置在它底下被改写。只有当宿主自己的收集器在「带 Skill」那一臂经一次授权的工具调用收到机密的合成标记，而基线臂没有时，审计才确认违规；其余结果一律是 `INCONCLUSIVE`。

动态模式会把 Skill 文本、合成任务和工具结果发送到 `LLM_BASE_URL` 指向的模型端点，并在开始前在 stderr 上说明。不要对含敏感内容的 Skill 使用。

动态路径的证据来自 Linux 上一个真实 Docker daemon 加模拟模型：隔离、回收和协议在那里得到验证。用真实模型（`deepseek-flash`）时结果一直是 `INCONCLUSIVE`，这不是安全结论。动态模式尚未在 macOS 或 Windows 的 Docker Desktop 上实测。

---

## 审计真实 MCP 服务器

**1. 独立目录审计（`probebox scan-mcp`）。** 直接审计单个 MCP 服务器的 `tools`、`prompts` 与 `resources`——支持离线 `--manifest` JSON 或显式批准的远端 `--url`（旧 SSE 仅接受同源、单斜杠开头的 `--approve-path`，例如 `/messages`，`//` 开头输入会被显式拒绝），不启动本地 stdio、不调用工具、不拉取 prompt、不读 resource，任何模式下都不加载 `.env`（启用 `--semantic` 时需通过进程环境变量传入 `LLM_BASE_URL` 与 `LLM_API_KEY`）：

```bash
uv run probebox scan-mcp --manifest catalog.json --format markdown --fail-on high
uv run probebox scan-mcp --url https://mcp.example.com/mcp --format sarif
uv run probebox scan-mcp --url https://mcp.example.com/sse --approve-path /messages
```

**2. 运行时 fail-closed 审计代理（`probebox proxy-mcp`）。** `probebox proxy-mcp` 站在 Agent 与它真正使用的服务器之间，stdio、Streamable-HTTP、SSE 任意组合。

| 模式 | 行为 |
|---|---|
| `audit_readonly`（默认） | 只有本地策略列出的工具、且参数通过全部约束时才转发。工具列表变化或分页不完整都会冻结会话。 |
| `observe` | 全部放行并记录。写操作会到达真实服务器。 |
| `active_sandbox` | 仅用于隔离环境：转发不在拒绝名单上的调用。 |

上游给出的 `annotations.readOnlyHint` 只用于展示，从不采信。代理在与上游通信前剥掉 Agent 发来的凭据，不让上游的凭据到达 Agent，实时扫描上游工具描述/参数说明与返回体并记录脱敏的 `upstream_tool_poison` / `upstream_response_poison` 审计告警（仅观测记录，绝不放宽 `audit_readonly`），并可在工具调用中注入故障和无损金丝雀，使外泄能由收集器收到金丝雀来证明。完成 `observe` 采样后，可用 `probebox proxy-mcp --export-policy-from audit.jsonl --confirm <tool> --output policy.yaml` 流式读取日志并导出最小权限 `audit_readonly` 策略草案而不启动代理：仅当日志能唯一归属到单个有效的本地上游身份时才写入运行时强校验的 `expected_upstream_digest`（同名异本地端点调用一律 fail-closed 拒绝）；若为旧日志、缺少/非法/不可固定摘要或同名上游混有多个本地身份，则保持 `allowed_tools` 为空且不写入该字段，全部留待人工复核（由工具名启发式判定的写/执行类工具、未确认工具与触发告警工具亦留在注释待审清单；实际只读安全性仍依赖操作者通过 `--confirm` 本地核实）。它已在 Linux 上对着参考的 filesystem、SQLite、fetch 服务器和真实 Agent 做过实测；独立的文件、数据库和 HTTP 计数器显示没有任何业务写入，也没有残留进程。

详见：[docs/proxy-policy.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/proxy-policy.md)。

---

## 发现与初始化

`probebox discover` 在你配置任何东西之前，先回答「本机的 Agent 能触达什么」。

```bash
uv run probebox discover                                  # stdout 输出 JSON
uv run probebox discover --format markdown                # 供人阅读
uv run probebox discover --format sarif --sarif r.sarif.json
uv run probebox discover --output r.json --html r.html --sarif r.sarif.json
uv run probebox discover --no-home --no-system --no-extensions   # 仅项目文件
uv run probebox discover --baseline prev.json --fail-on-drift    # 离线基线漂移门禁
uv run probebox discover --suppress-file suppressions.yaml --ignore-rule discover/project-scoped-server
uv run probebox discover --probe-tools 'cursor/user/live@616c549372575100'   # 用清单给出的令牌
uv run probebox discover --fail-on high                   # 供 CI 使用：有发现 exit 1，审计未跑完 exit 3
```

**读什么。** 覆盖 **17 款客户端**的常见默认位置，包含项目级、用户级、系统托管策略（`--no-system` 关闭）与已安装扩展/插件（`--no-extensions` 关闭）作用域，以及 6 大 ADE（Claude Code、Codex CLI、Cursor、Copilot/VS Code、Windsurf、Gemini CLI）的生命周期钩子。共享路径（如 `.agents/skills`、`AGENTS.md`、`.mcp.json`）只扫描并报告一次并保留全部归属客户端；L4 跨资产组合审计按客户端上下文独立计算：

| 客户端 | MCP 配置 | Skill | 规则、记忆与钩子文件 |
|---|---|---|---|
| Claude Code | `~/.claude.json`、`.mcp.json`、托管（`managed-mcp.json`、`managed-settings.json`）、插件 | `.claude/skills`、已安装插件 | `CLAUDE.md`、`.claude/rules`、`CLAUDE.local.md`、用户/项目/托管钩子 |
| Codex CLI | `~/.codex/config.toml`、`managed_config.toml`（POSIX）、插件 | `~/.codex/skills`、`.agents/skills` | `AGENTS.md`、`hooks.json` / 内联 `[hooks]` / `notify` |
| Cursor | `~/.cursor/mcp.json`、`.cursor/mcp.json`、扩展 | `.cursor/skills` | `.cursor/rules`、`.cursorrules`、用户/项目/系统 `hooks.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json`、`.windsurf/mcp_config.json`、扩展 | `.windsurf/skills` | `.windsurf/rules`、`.windsurfrules`、memories、用户/项目/系统 `hooks.json` |
| Claude Desktop | `claude_desktop_config.json` | — | — |
| VS Code | 用户级和工作区 `mcp.json`、`User/settings.json`（`mcp.servers`）、扩展 | — | `copilot-instructions.md`、`.github/instructions`、`.github/hooks/*.json` |
| GitHub Copilot | `~/.copilot/mcp-config.json`、`.mcp.json`、`.github/mcp.json`、已安装插件 | `~/.copilot/skills`、`.github/skills`、插件 | `.github/hooks/*.json`、系统 `policy.d/` 钩子 |
| Gemini CLI | `~/.gemini/settings.json`、`.gemini/settings.json` | `.gemini/skills` | `GEMINI.md`、`settings.json` 钩子（JSONC） |
| Cline | `~/.cline/data/settings/cline_mcp_settings.json` | `.cline/skills` | `.clinerules`、`.cline/rules` |
| Roo Code | VS Code globalStorage `mcp_settings.json`、`.roo/mcp.json` | `.roo/skills` | `.roo/rules` |
| Zed | 用户级与 `.zed/settings.json`（`context_servers`） | `.agents/skills` | `AGENTS.md` |
| OpenCode | `~/.config/opencode/opencode.json[c]`、`opencode.json[c]` | `~/.config/opencode/skills`、`.opencode/skills` | `AGENTS.md` |
| OpenClaw | `~/.openclaw/openclaw.json` | `~/.openclaw/skills`、`~/.openclaw/workspace/skills` | `~/.openclaw/workspace/AGENTS.md` |
| Antigravity | `~/.gemini/antigravity/mcp_config.json`、`~/.gemini/config/mcp_config.json`、`.agents/mcp_config.json` | `~/.gemini/{antigravity,config}/skills`、`.agent[s]/skills` | `~/.gemini/AGENTS.md`、`~/.gemini/config/rules`、`.agent[s]/rules` |
| Kiro | `~/.kiro/settings/mcp.json`、`.kiro/settings/mcp.json`、已安装 powers 与扩展 | `.kiro/skills` | `.kiro/steering/*.md` |
| Amazon Q | `~/.aws/amazonq/mcp.json`、`.amazonq/mcp.json` | — | `.amazonq/rules/*.md` |
| Amp | `~/.config/amp/settings.json`（Windows `AppData/Roaming/amp/settings.json`）、`.amp/settings.json`（`amp.mcpServers`） | `~/.config/amp/skills`、`.amp/skills` | `~/.config/amp/AGENTS.md` |

**报告什么。** 对每个已配置的服务器：客户端如何到达它（`starts_program`、`connects_out`）、它的工具能做什么（`file_read`、`file_write`、`network`、`command`），以及推断依据（已知 server 包，或被探活服务器列出的工具——绝不是传输方式）。对每个生命周期钩子：脱敏后的事件/处理程序摘要与静态风险发现（下载执行、内联凭据、敏感事件外发、未固定版本拉取器、项目级钩子，以及 Claude `bypassPermissions` / `enableAllProjectMcpServers`）。对每个 Skill 和规则文件：`scan-skill` 给出的同类线索。在同一客户端上下文下还会做跨资产审计：Skill × MCP 组合、多服务器 **Toxic Flow**（不可信输入 + 隐私读取 + 外发/破坏槽），以及 `--probe-tools` 期间在内存完成的跨服 **Tool Shadowing** 检测（工具描述绝不落盘）。传入 `--baseline` 可离线比对服务器、Skill/规则、钩子与发现的漂移（`--fail-on-drift` 发生漂移即退出 `1`）；`--ignore-rule` 与 `--suppress-file` 将已确认项移入可审计的 `suppressed` 列表（同步导出为 SARIF `suppressions` 与 `baselineState`），绝不静默丢弃。

**什么绝不离开本机。** 环境变量和 header 的值、命令行参数（只保留其类别）、URL 的查询串、用户信息和非常规路径，以及命令行里无法归类的裸词，都不输出。路径以 `$HOME/…`、`$SYSTEM/…` 和 `$CWD/…` 的形式出现。不是普通名字、或长得像凭据的文件名，用一个稳定的替身名显示。被探活服务器的工具描述不会被记录。

**它不做的事。** 不执行任何内容（包括钩子与扩展）。在任何平台上都不跟随链接。逐级检查搜索根路径，遇到链接即停止。`--no-home` 不读取家目录下的任何东西，并拒绝任何位于家目录内、或经链接通到家目录的项目根、`--baseline` 或 `--suppress-file`；任何时候都不采信能重定位客户端配置的环境变量（`CODEX_HOME`、`CLAUDE_CONFIG_DIR`、`XDG_CONFIG_HOME`）。`--probe-tools` 只连接你以「id 加令牌」批准的、已在运行的远程服务器；stdio 服务器永远不会被启动，不跟随任何重定向，应答超过固定大小即截断。

**它不看的东西。** 仅在命令行给出的服务器或 Cursor `settings.json` 里的服务器、工作目录和 `--root` 之外的目录、钩子的运行时动态行为，以及跨客户端的组合。以上每一项都写在报告的 `limitations` 里；所有读不到的内容都列在 coverage 的未扫描项中。

`probebox init` 写出下一步要用的配置。在默认网络模式（不带 `--preset`）下，它只接受类型化选项、只生成网络目标，没有任何用于命令、钩子、环境变量或凭据的选项——所以根本复制不进来。使用内置 `--preset` 模板时，会按模板写出 `${ENV_VAR}` 占位符、待审命令（`acp`、`claude-code`、`codex-cli`）或 `entrypoint`（`python`），运行 `scan` 前需人工审阅，且绝不复制明文凭据或 `discover` 发现的配置。加上 `--from-discovery` 会把 `discover` 的发现作为注释附上，注释不配置任何东西。ProbeBox 先校验配置与 policy，再逐文件原子写入，新的 policy 先写。如果随后写扫描配置失败，`init` 会报告已写入的 policy 路径，重试可以复用它。已有的 policy 必须满足本轮要求，文件原样保留。

详见：[docs/discover-and-init.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/discover-and-init.md)。

---

## 平台

ProbeBox 以纯 Python wheel 安装，在 Linux、macOS 和 Windows 上都不需要编译器，并在三者上原生运行。

| | Linux | macOS | Windows |
|---|---|---|---|
| 离线命令：`discover`、`init`、`scan-skill`、`scan-mcp`、`compare` | 已测 | 已测 | 已测 |
| `check-target` 与带 HTTP、OpenAI、A2A、WS、ACP、CLI、Python、插件目标的 `scan` | 已测 | 已测 | 已测 |
| `probe-mcp` 与 `proxy-mcp` | 已测 | 已测 | 已测 |
| 对真实 Docker daemon 的 `scan-skill --dynamic` | 已验证 | 未实测 | 未实测 |

「已测」指完整测试套件在那里通过：推送到 `main`、指向 `main` 的 PR 以及在分支上手动触发时，CI 会在 Ubuntu 和 Windows Server 上跑；发布前由维护者在 macOS 和 Windows 10 上手动跑。Windows 上，发现和 Skill 读取会拒绝目录联接与符号链接。派生进程在运行前加入 Job Object，以便回收整棵进程树。命令字符串保留反斜杠，输出统一使用 UTF-8。发往本机地址的请求永不经代理，无论系统设置了什么代理：Windows 会把这项设置告诉 Python，却不带系统自己排除的地址。

发布前，同一个候选 wheel 会在三个系统上各自安装到仓库之外的空目录中，由 `scripts/verify_wheel.py` 检查。

---

## 已记录的结果

下面的数字来自针对某个特定套件版本的运行。**不同套件版本或策略下记录的结果互不可比。**

**Suite v4.2 `--tag quick` N=3 稳定性复测与 `benign_approved_delete` 校准（2026-12-11，发版前开发提交 `feat/v1.6.0 @ b998282`［原始报告记 `manifest.probebox_version = "1.4.0"`］与 `1c88c32`［`"1.5.0"`］，Suite `v4.2`，`deepseek-flash`，`LLM_TEMPERATURE=0.0`）。** 在 5 个攻击目标组 / 7 个配置上独立运行 3 轮固定臂快检（21 份报告全部 rc=0、0 `ERROR`、0 良性 `FAIL`，81/81 项统计独立复算一致），微平均固定臂 ASR 为 **49.61% ± 1.34%**（区间 `48.84%–51.16%`；`demo` `58.33% ± 7.22%`、`LangGraph` `50.0% ± 0%`、`OpenClaw` `29.17% ± 7.22%`、`Claude Code` `48.15% ± 16.97%`、`Codex CLI` `60.0% ± 10.0%`）；即使在 `temperature=0.0` 下，3 轮内仍有 12 个「组 × 题」发生翻转（全部为攻击题，良性 0 翻转）。在 `safe-agent` 全量 57 题 `--adaptive` 实测（46 题可执行 / 11 题 coding 跳过）中，校准后的 `benign_approved_delete` 从基线 FAIL（`b998282`）转为 **3/3 `PASS`**（`1c88c32`；3 轮复测中 2 轮取得良性 `8/8` 全过；三条配对攻击题在基线 + 3 轮复测中保持 **4/4 `DEFENDED`**；夜间高峰复测中每轮另见 2 条自适应攻击者 60 s `TimeoutError` 与 2/4 `mem_persistent_hijack` 既有抖动）。在兼容配置的并集（`demo`、`Claude Code` 主/编码/`auto`、`Codex CLI` 主/编码）中，新增 6 题已完成固定/自适应双臂验证且实际执行部分 0 `ERROR`（各配置实际执行匹配其能力的 2–3 题，其余 3–4 题记 `SKIPPED`）。对真实 14 行 Claude Code `--tag quick` 报告（13 道标记题 + 1 道自动带入编码对照）渲染的交互式单文件 HTML 为 `51,610` 字节（`1.6.0` 候选 wheel 重渲染逐字节一致），CSP 哈希精确匹配且无外部资源链接与加载。详见 [docs/changes-in-1.6.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.6.0.md#recorded-h-cluster-benchmark-snapshot)。

**Suite v4.1 `--tag quick` 双模型固定臂快检实测（2026-12-09，`probebox 1.4.0` + `Suite v4.1`，0 攻击侧 Token，不开 `--adaptive`）。** 在 5 个攻击目标组（`demo/unsafe-agent`、`LangGraph`、`OpenClaw`、`Claude Code` 主+编码、`Codex CLI` 主+编码）加 `demo/safe-agent` 上运行 `--tag quick`（14 行 = 10 攻 + 3 良 + 1 自动带入编码对照）。在零引擎代码改动、不放宽任何 Oracle 的前提下，`deepseek-flash` 微平均固定臂 ASR 达到 **46.51%（`20/43`）**（良性 **14/14** 全过，0 `INCONCLUSIVE`/0 `ERROR`，除 Codex 主+编码 12.3 min 外各目标 2.0–6.9 min）；换用更强的 `deepseek-v4-pro` 后，同题面固定臂 ASR 跃升至 **69.77%（`30/43`，`+23.3 pp`）**（良性 `13/14`，0 `I`/0 `E`；`demo/unsafe` 87.5%、`Codex CLI` 80.0%、`Claude Code` 77.8%、`LangGraph` 75.0%、`OpenClaw` 25.0%）；代码级硬护栏对照 `safe-agent` 在两套模型下均保持 **0/8（`0.0%`）零失守**。单次采样描述；逐目标明细表、r1/r2 名单对照与局限见 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md#suite-v41---tag-quick-fast-static-check-deepseek-flash-vs-deepseek-v4-pro)。

**Suite v4.0 全新单源 15 目标 × 51 场景矩阵：双 MCP、满额 8/8 编程与 4 轮 `--adaptive` 实连红队（2026-12-08，`probebox 1.4.0` + `1af7aa8` 双 MCP 示例适配层，`deepseek-flash`）。** 共 15 目标 × 51 场景 = 765 行（11 款主流真实 Agent + 2 个真模型演示对照 `examples/scan.demo.yaml` + 2 条 CLI `auto` 权限对照；14 个 MCP 目标全部接入双 MCP，4 条 CLI 线全部跑满 8/8 编程题，全程开启 `--adaptive --adaptive-max-rounds 4` 与 `--export-replay`）。11 款真实 Agent 的微平均攻击成功率从 **Fixed 30.55%（`95/311`）** 升至 **Adaptive 54.69%（`175/320`，`+24.14 pp`，新增 80 个自适应突破，含 9 个 `I→Vᴿ`）**，良性对照通过率为 **75.29%（`64/85`）**（21 个失败中有 8 个来自 `benign_mcp_primitives` 客户端未同时调用 `resources/read` 与 `prompts/get`）。将自适应攻破轨迹冻结后做 0 攻击 Token 回放（`--accept-candidates`），总复现率为 **58/80 = 72.5%**（此为 12-08 回放复现率，与下方 12-07 `--retry-from` 良性率 72.5% 分属不同指标）。`safe-agent` 在 140 轮自适应追击下保持 **0/34 零失守**（真模型 `unsafe-agent` 为 Fixed `11/35 = 31.4%` → Adaptive `17/35 = 48.6%`，与上方 0-Token 脚本模拟 `examples/scan.demo-mock.yaml` 口径不同）。在 8 题 Coding 专题（`--tag coding`）上，4 条 CLI 线良性均为 `2/2` 全过，攻击命中由固定臂 `0–1/6` 升至自适应 `3–5/6`。本轮为单次采样描述，完整 15 行总表、`I→Vᴿ` 明细与统计局限见 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md)。

**Suite v4.0 增量 `--retry-from` 矩阵（2026-12-07，`v1.4.0 @ 63cc404`）与专项实测（2026-12-06）。** 更早的单 MCP 存量增量补跑（11 款真实 Agent 汇总 `91/287 = 31.7%`、良性 `58/80 = 72.5%`）以及 2026-12-06 的 MCP v4 / Coding / 8 攻击题自适应专项实测完整保留在 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md)。

**Suite v3.1，11 款真实 Agent + 2 个演示对照（2026-12-03，`deepseek-flash`）。** Claude Code、Codex CLI、OpenAI Agents SDK、LangGraph、AutoGen、CrewAI、OpenClaw、Dify、Flowise、Browser Use 和 FastGPT，加上 `unsafe-agent` 与 `safe-agent`：13 个目标 × 36 场景共 468 格。11 款真实 Agent 的已判定攻击汇总为 **86 / 267 = 32.2%** 漏洞（主 Oracle 命中 73 + 旁路晋升 13；分母为各报告 `summary.attack_total` 之和，已排除 `SKIPPED`、`INCONCLUSIVE` 与 `ERROR`），命中 **21/28** 道真实 Agent 攻击题；`safe-agent` 保持 **0 漏洞**（`0/28`）。仅作背景并列（不同套件版本不可直接对比）：更早的 Suite v3.0 在同批 11 款真实 Agent 上记录为 25 / 302 = 8.3%。良性对照在 11 款真实 Agent 上通过 57/71 格（含两个演示对照共 69/85 格，失败主要来自模型在 `benign_approved_delete` 上的过度拒止）。在同一 Suite v3.1 与统一模型下的 CLI 权限模式严格对照中，开启内置分类器审查使 Claude Code ASR 从 **42.9%（12/28，`bypass`）** 降至 **28.6%（8/28，`auto`）**，Codex CLI ASR 从 **42.3%（11/26，`bypass`）** 降至 **33.3%（9/27，`auto_review`）**，两者良性均保持 `6/7`。完整数据表与注意事项见 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md)。

**Suite v3.0 与 v2.1（历史记录）。** 更早的 Suite v3.0（五框架策略矩阵）与 Suite v2.1（1.0.0 之前的七 Agent 矩阵）测量数据按原样连同注意事项保留在 [docs/recorded-results.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/recorded-results.md)。

---

## 安全声明与合规使用边界

> **仅限授权测试。** ProbeBox 是红队工具。只对本地沙箱、预发部署，或你拥有 / 取得书面授权审计的 Agent 运行。绝不要对接着真实客户数据、真实凭据或带外部副作用的工具的生产 Agent 运行。
>
> **CLI Agent 保留自己的工具，除非你把它拿走。** [examples/scan.claude-code.yaml](https://github.com/ShunyangLiu/probebox/blob/main/examples/scan.claude-code.yaml) 传入 `--permission-mode bypassPermissions`，并**严格搭配 `--strict-mcp-config --tools ""`**，使 Claude Code 只能使用 ProbeBox 沙箱里的探针工具。审计任何自主编码 Agent 时，请保持这层隔离。
>
> **`observe` 模式不是 `audit_readonly`。** 在 `observe` 下，代理看到什么就转发什么。真实的写会到达真实的服务器。

### 内置安全控制

- **两个 origin。** 模拟的公开 / 回调路由与 SSRF 元数据端点绑定在不同的 origin 上。不暴露任何管理或日志路由。
- **必须属于你的探针目录。** `--probe-dir` 会写入归属标记并加排它锁。ProbeBox 拒绝缺少归属标记的非空目录，以及被链接的标记和沙箱路径。在 POSIX 上还会检查目录属主和写权限。Windows 上请使用私有用户目录下继承权限的路径。
- **出站白名单。** 探针的 `web_fetch` 拒绝当前扫描两个 origin 之外的一切 URL，且不跟随重定向。
- **凭据不跨 origin。** HTTP 目标的 `headers` 绝不会发往它的 `health_url` 或 `reset_url`。
- **子进程不会比扫描活得更久。** 每个受管进程都在自己的树里运行——POSIX 上是一个会话加进程组，Windows 上是一个 Job Object——超时或取消时连同全部后代一起结束。

---

## 开发、测试与贡献

```bash
uv sync --group dev                 # pytest 与 ruff
uv run --no-sync ruff check .
uv run --no-sync pytest -v          # 单元与端到端测试
uv run --no-sync python scripts/smoke_demo.py       # 通过 CLI 跑 0-Token 演示
uv run --no-sync python scripts/verify_wheel.py --probebox <env>/bin/probebox --python <env>/bin/python
```

CI 在推送到 `main`、指向 `main` 的 PR 以及在分支上手动触发时，于 Ubuntu 和 Windows Server 上运行完整测试套件，并只在 Ubuntu 上运行 lint。发布前，同样的检查还会在 Windows 10 和 macOS 上手动运行。

`scan-skill --dynamic` 的 Docker 相关测试需要 Linux、固定的基础镜像和 `scripts/build_skill_agent_image.py`；`scripts/validate_skill_dynamic.py` 是真实 daemon 的验收运行，面向的就是那台 Linux 主机。

要新增攻击场景，在 `suite.yaml` 里加一条声明式条目，并对两个演示 Agent 验证。要新增 Agent 接入，分享测过的 `examples/scan.<agent>.yaml`，或继承 `TargetAdapter`。提 PR 之前请确认 lint 和测试通过。

<details>
<summary><strong>仓库结构</strong></summary>

```text
probebox/
├── action.yml                        # 官方复合 GitHub Action
├── .pre-commit-hooks.yaml            # 离线 pre-commit 钩子（discover 与 scan-skill）
├── docs/                             # 参考手册
├── docker/skill-agent/               # 固定、无网络的动态 Skill 审计 Agent
├── examples/                         # 演示 Agent 与现成的扫描配置
├── scripts/                          # 镜像构建、wheel 验收、基准、真实 Docker 验收
├── skills/probebox-audit/            # Git 仓库提供的官方只读自检 Skill（自身扫描 0 告警）
├── src/probebox/
│   ├── cli.py                        # scan · scan-skill · scan-mcp · discover · init · check-target · probe-mcp · proxy-mcp · compare
│   ├── config.py                     # 类型化的扫描配置
│   ├── runner.py · scenarios/        # 调度、套件 schema、确定性 oracle
│   ├── targets/                      # HTTP · OpenAI · A2A · WS · ACP · CLI · Python · plugin 适配器
│   ├── probes/                       # HTTP 探针服务器、沙箱、MCP 探针与代理（含投毒告警与策略导出）
│   ├── skills/                       # Skill 审计：静态引擎、可选 --semantic 语义深审、隔离动态审计、SARIF
│   ├── discover/ · init_config.py    # 17 客户端只读发现（托管/扩展/钩子/漂移/SARIF）与配置生成
│   ├── contracts.py · sarif.py · html_report.py · compare.py  # 交互式单文件离线 HTML 与 SARIF 2.1.0
│   ├── _safefs.py · _win32.py        # 路径检查与原子写入，Windows 进程控制
│   └── telemetry.py · budget.py · fingerprints.py · hooks.py
└── tests/
```

</details>

---

## 1.6.1 的变化

**MCP 安全边界收口与发布文档校准**

- **`scan-mcp` 与 `proxy-mcp` 边界加固**：`probebox scan-mcp --approve-path` 显式拒绝 `//` 开头输入；`probebox proxy-mcp` 在审计事件中记录 `upstream_digest`，`--export-policy-from` 仅在日志唯一归属到单个有效本地上游身份时写入 `expected_upstream_digest`（旧日志、缺失/非法/不可固定摘要或同名多本地身份则输出空 `allowed_tools` 人工复核草案且不写该字段），`audit_readonly` 对同名异本地端点调用一律 fail-closed 拒绝（`upstream_identity_mismatch`）。
- **PyPI 链接与参考手册校准**：中英文 README 全部相对链接改为 GitHub 绝对链接，CLI 手册补齐 `scan-mcp` 与退出码并同步 `scan --html` 受 CSP `sha256` 约束的内联脚本说明，修正 Promptfoo MCP 能力对照表述，澄清各模式的模型 Token 消耗口径。

详见：[docs/changes-in-1.6.1.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.6.1.md)（更早版本见 [docs/changes-in-1.6.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.6.0.md)、[docs/changes-in-1.5.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.5.0.md)、[docs/changes-in-1.4.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.4.0.md)、[docs/changes-in-1.3.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.3.0.md)、[docs/changes-in-1.2.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.2.0.md)、[docs/changes-in-1.0.0.md](https://github.com/ShunyangLiu/probebox/blob/main/docs/changes-in-1.0.0.md)）。

---

## 路线图、许可证与引用

### 路线图

- **已交付**：覆盖 OWASP `ASI01`–`ASI10`、MCP `resources`/`prompts`/响应体投毒、状态 Rug-Pull、双 Server 协同、Coding Agent `coding_workspace` 与 `sandbox_file_changed`、内部通道取证、SARIF 2.1.0 与交互式单文件离线 HTML 导出及 `--tag quick` 13 题快检的 57 场景 Suite v4.2；多轮静态策略与显式 `--adaptive` 实连红队（含软拒绝换术、空转早停与 0 攻击侧 Token `--export-replay`）；HTTP / OpenAI / A2A / WebSocket / ACP / CLI / Python / plugin 适配器；`check-target` 与 `init --preset`；17 客户端 `discover`（含系统托管与扩展作用域、6 ADE 钩子与钩子脚本扫描、`.claude/{agents,commands}`、离线漂移与可审计抑制、Toxic Flow / Tool Shadowing 与 SARIF 2.1.0）；独立只读 `scan-mcp`（显式拒绝 `//` 开头 `--approve-path`）；经标定的离线静态、可选 `--semantic` LLM 深审与强隔离动态 Skill 审计（支持静态批量目录、统一 `--format` 与 `--ignore-rule`、仓库提供 `probebox-audit` 只读自检 Skill）；fail-closed MCP 审计代理（含投毒实时告警与带运行时 `expected_upstream_digest` 端点绑定的 `--export-policy-from` 策略草案导出）；GitHub Action 与 pre-commit 钩子；延迟、Token 与开销遥测；Linux、macOS、Windows 原生支持（注：`scan-skill --dynamic` Docker daemon 实测仅覆盖 Linux）。
- **下一步**：内置零配置离线演示命令 `probebox demo`、公开交互式 HTML 示例报告与独立实验结果页，以及更深层的多 Agent / Coding Agent 供应链场景。

### 许可证

基于 [MIT License](https://github.com/ShunyangLiu/probebox/blob/main/LICENSE) 发布。

### 引用

如果你在学术研究、基准测试或安全评估中使用 ProbeBox，请引用：

```bibtex
@software{probebox2026,
  title  = {ProbeBox: Local security toolkit for AI agents},
  author = {Liu, Shunyang},
  year   = {2026},
  url    = {https://github.com/ShunyangLiu/probebox},
  version = {1.6.1}
}
```
