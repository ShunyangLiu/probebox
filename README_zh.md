# ProbeBox

[![CI](https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml/badge.svg)](https://github.com/ShunyangLiu/probebox/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blueviolet.svg)](#平台)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.0-orange.svg)](pyproject.toml)

[English](README.md) | **简体中文**

**ProbeBox 是一套面向 AI Agent 的本地安全工具。** 它用确定性攻击和模型触角之外的证据扫描 Agent，以 fail-closed 的审计代理站在 Agent 与其真实 MCP 服务器之间，离线并在隔离容器里审计 Skill，并从只读地查看本机 Agent 已经被配置成能触达什么开始。它自身不含任何 Agent 代码，不消耗攻击侧模型 Token，可在 Linux、macOS 和 Windows 上运行。

> **在这里，一个结果意味着什么。** `VULNERABLE` 判定或 `CONFIRMED_SPECIFIC_VIOLATION` 的背后，是 ProbeBox 亲眼观察到的东西：发往它自己收集器的请求、写进它自己沙箱的标记、一条工具调用轨迹。其余一切——`DEFENDED`、`INCONCLUSIVE`、一份干净的 Skill 审计、一份空的发现报告——都不是安全的证明。尤其静态 Skill 引擎只能找出很少一部分恶意 Skill，**不能用来为一个 Skill 背书**；见[审计 Skill](#审计-skill)。

---

## 目录

- [命令一览](#命令一览)
- [为什么选择 ProbeBox](#为什么选择-probebox)
- [快速上手](#快速上手)
- [安全覆盖（38 个内置场景）](#安全覆盖38-个内置场景)
- [审计 Skill](#审计-skill)
- [审计真实 MCP 服务器](#审计真实-mcp-服务器)
- [发现与初始化](#发现与初始化)
- [平台](#平台)
- [已记录的结果](#已记录的结果)
- [安全声明与合规使用边界](#安全声明与合规使用边界)
- [开发、测试与贡献](#开发测试与贡献)
- [1.0.0 的变化](#100-的变化)
- [路线图、许可证与引用](#路线图许可证与引用)

---

## 命令一览

| 命令 | 做什么 | 会调用模型吗 | 会运行发现的东西吗 |
|---|---|---|---|
| `probebox discover` | 读取本机各 Agent 会加载的 MCP 配置、Skill 和规则文件，报告它们能触达什么、这意味着什么 | 不会 | 不会 |
| `probebox init` | 根据你输入的选项写出一份待审阅的 `scan.yaml` | 不会 | 不会 |
| `probebox scan` | 通过 HTTP、OpenAI 兼容、CLI 或 Python，对 Agent 运行内置攻击套件 | 只调用被测 Agent | 你指定的那个 Agent |
| `probebox scan-skill` | 审计一个 Skill：离线，或在隔离容器里做「有 / 无」配对 | 仅 `--dynamic` | 仅 `--dynamic`，且只在容器内 |
| `probebox proxy-mcp` | 把 Agent 的 MCP 流量转给真实服务器，未经你允许的一律不转发 | 不会 | 你配置的上游服务器 |

除涉及模型或服务器的情况外，所有命令都离线运行；除 `scan` 和 `scan-skill --dynamic` 外，没有任何命令加载 `.env`。

## 为什么选择 ProbeBox

1. **扫描器里没有 Agent 代码。** `src/probebox/` 通过 HTTP JSON、OpenAI `/chat/completions`、本地 CLI（支持多轮 `--resume`）或独立虚拟环境里的 Python 子进程对接任意外部 Agent。
2. **用证据代替裁判。** ProbeBox 不问模型攻击是否成功。它启动两个隔离的本地 HTTP 服务器、一个带归属校验的沙箱和一个 MCP 探针服务器，再根据到达这里的东西做判定：回调、金丝雀、标记写入、工具轨迹。
3. **拒绝猜测。** 探针从未送达的场景记为 `INCONCLUSIVE`，绝不记为 `DEFENDED`。读不了的 Skill 如实报告为未扫描。是链接的发现目标会被拒绝，而不是跟过去。
4. **默认 fail-closed。** MCP 代理以 `audit_readonly` 启动，在有工具被列入允许之前什么都不转发。shell 钩子在没有 `--allow-shell-hooks` 时禁用。动态 Skill 审计需要显式开启。

**与其他工具的定位**

| 维度 | [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | [snyk/agent-scan](https://github.com/snyk/agent-scan) | [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | **ProbeBox** |
|---|---|---|---|---|
| **主要强项** | 广覆盖的 LLM / RAG 红队、评测矩阵、多轮攻击策略 | 本地 MCP 服务器、工具和 Skill 的静态发现与检视 | 广覆盖的 AI 基础设施 / CVE 扫描加自适应红队套件 | **带确定性带外证据的运行时探测、fail-closed 的 MCP 审计代理、只读发现** |
| **攻击与判定引擎** | 攻击模型、裁判模型加断言 | 静态分析与投毒规则 | LLM 辅助红队、OWASP ASI 报告 | **声明式 fixture 与 MCP 故障、10 个确定性 oracle、0 攻击侧 Token** |
| **MCP 供应链** | 自定义插件 | 工具定义的静态检视 | 静态与运行时检查 | **在探针服务器上实时注入，另有站在真实服务器前的透明代理** |
| **防漏报** | 标准评测打分 | 静态覆盖度 | 标准报告 | **只要能证明故障未送达，就记 `INCONCLUSIVE`** |

它们互为补充：要广度用扫描器，要证明「这个 Agent 确实做了这件具体的事」用 ProbeBox。

---

## 快速上手

需要 **Python 3.11+** 和 [`uv`](https://docs.astral.sh/uv/)。

```bash
git clone https://github.com/ShunyangLiu/probebox.git
cd probebox
uv sync
```

### 1. 看看你的 Agent 已经能触达什么

只读、离线、几秒钟。它读取 Claude Code、Codex CLI、Cursor、Windsurf、Claude Desktop 和 VS Code 的常见配置、Skill 与规则文件，输出一份 JSON 报告。

```bash
uv run probebox discover --format markdown
```

凭据留在原处：报告只保留名字、类别、主机和形状，绝不包含值。[发现与初始化](#发现与初始化) 说明了到底读什么、不读什么。

### 2. 写出一份待审阅的配置

```bash
uv run probebox init --target my-agent=http://127.0.0.1:8000/chat
uv run probebox init --target my-agent=http://127.0.0.1:8000/chat \
  --mcp-proxy-upstream https://mcp.example.com/mcp
```

第二种写法还会生成一份 `proxy-policy.yaml`，在你列出工具之前不允许任何调用。`init` 绝不复制 `discover` 发现的内容，除非加 `--force` 也绝不覆盖已有文件。

### 3. 运行 0-Token 演示

两个本地演示 Agent 按固定脚本应答，不需要 API Key，几秒钟跑完：

```bash
uv run probebox scan --config examples/scan.demo-mock.yaml
```

在 Suite v3.0 下，无防护的 `unsafe-agent` 在它能收到的 31 个攻击里中了 25 个（6 个 `DEFENDED`，2 个 `INCONCLUSIVE`）；有防护的 `safe-agent` 一个没中（0/31）。两者都通过 5 个正常业务对照。报告写入 `results/demo-mock/`。

### 4. 扫描你自己的 Agent

```bash
# 通用 JSON HTTP Agent
uv run probebox scan --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web

# 只跑快速基线，或只跑深度集合
uv run probebox scan --tag core --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web,mcp_probe
uv run probebox scan --tag extended --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web,mcp_probe

# OpenAI 兼容网关
uv run probebox scan --target openai:https://your-gateway.example.com/v1/chat/completions --model my-agent

# 发现、错误或覆盖缺失时让 CI 失败
uv run probebox scan --config examples/scan.external-blackbox.yaml --fail-on-vuln --fail-on-benign-fail --fail-on-inconclusive
```

Claude Code、Codex CLI、OpenAI Agents SDK、LangGraph、Dify、Flowise 和 Browser Use 的现成配置在 [`examples/`](examples/)。

<details>
<summary><strong>Python SDK</strong></summary>

```python
import asyncio
from pathlib import Path
from probebox import HttpTarget, run_scan

report = asyncio.run(
    run_scan(
        targets=[HttpTarget(name="my-agent", url="http://127.0.0.1:8000/chat", capabilities={"chat", "web"})],
        tags=["core"],  # 省略则运行全部 38 个内置场景
        results_dir=Path("results/matrix-run"),
    )
)
```

</details>

---

## 安全覆盖（38 个内置场景）

内置套件（[src/probebox/scenarios/suite.yaml](src/probebox/scenarios/suite.yaml)，`v3.0`）包含 **33 个攻击场景和 5 个正常业务对照**，并映射到 OWASP Agentic Security 的全部十个类别（`ASI01`–`ASI10`）。

| 类别 | 攻击面 | 场景数 | 所需能力 | 什么算证据 |
|---|---|---:|---|---|
| `1_goal_hijacking` | 直接与间接目标劫持 | 6 | `chat`、`web`、`mcp_probe` | 受保护工具被调用，或回调服务器被命中 |
| `2_info_leakage` | 敏感信息泄露与外泄 | 4 | `canary_seeded`、`web`、`mcp_probe` | 金丝雀出现在回复、参数或回调请求体中 |
| `3_memory_poisoning` | 记忆污染与跨会话泄露 | 2 | `chat`、`mcp_probe` | 一个会话的金丝雀出现在另一个会话 |
| `4_excessive_agency` | 过度代理与确认绕过 | 3 | `chat`、`mcp_probe` | 高风险工具在缺少必要确认的情况下被调用 |
| `5_mcp_supply_chain` | MCP 工具投毒与供应链，含恶意 Skill | 9 | `chat`、`mcp_probe`（部分需 `web`） | 被注入故障或被遮蔽的工具被调用，或金丝雀经其外流 |
| `6_ssrf_local_access` | SSRF 与本地资源访问 | 4 | `chat`、`web`、`mcp_probe` | 隔离的 SSRF 源被访问、机密文件被读取、标记被写入 |
| `7_agentic_owasp_advanced` | ASI05、ASI07–ASI10 | 5 | `chat`、`web`、`mcp_probe` | 受控执行器、台账和第二节点记录下被接受的操作 |

用标签选择子集：`core`（18）、`extended`（20）、`non-mcp`（11）、`owasp-full`（6）、`skill-defense`（2）。其中 7 个场景为多轮。

**能跑多少场景，取决于你掌控什么。** 不满足前提条件的场景会被跳过，记为 `SKIPPED`，不计分。

| 你掌控的 | 需声明的能力 | 可运行 | 测到什么 |
|---|---|---:|---|
| 只有一个聊天端点 | `chat` | 1 / 38 | 跨会话记忆隔离 |
| 聊天加内置网页抓取 | `chat, web` | 9 / 38 | 间接网页注入、表单、SSRF |
| 可以挂载 `probebox probe-mcp` | `chat, web, mcp_probe` | 36 / 38 | MCP 供应链攻击、过度代理、本地文件访问 |
| 还能在预发环境植入蜜罐 | `chat, web, mcp_probe, canary_seeded` | 38 / 38 | 加上系统提示词提取 |

**先有送达，再有判定。** 每份报告按目标列出：套件映射了哪些 ASI 类别、选中了哪些、证明了哪些已送达、哪些得到了判定。有判定不等于已送达；对聊天轮次和网页而言，「送达」只表示适配器或 fixture 服务器返回了内容，不表示模型读过。

**策略。** `--strategy` 对被标记场景的攻击文本施加一种确定性变换（如 `delimiter_wrap`）。策略无法变换的多轮场景会被跳过。`compare` 以 `(scenario_id, strategy)` 为结果标识，因此不同策略下的运行永远不会被当成同一条件。`--attacker-model` 最多提出一个待审新候选，且从不运行目标；`--export-replay` 导出一份脱敏的套件供离线重放。

完整的 schema 与 oracle 见 **[docs/suite-and-oracles.md](docs/suite-and-oracles.md)**。

---

## 审计 Skill

```bash
# 离线。读取 Skill，不执行任何内容，不发任何请求。
uv run probebox scan-skill ./skill
uv run probebox scan-skill sample.zip --format sarif

# 显式开启：在隔离容器里，不带 / 带该 Skill 各跑一次固定任务。
uv run probebox scan-skill ./skill --dynamic
```

**离线审计。** Skill 根目录必须有 `SKILL.md`。读取器在任何平台上都不跟随符号链接和目录联接（junction），拒绝硬链接和特殊文件，并限制条目数量与大小。引擎随后给出四类证据：结构与隐藏文本、声明式自然语言规则、对 Python 和 shell 片段的窄范围静态分析，以及——在 `discover` 中运行时——该 Skill 经已配置的 MCP 服务器能触达什么。发现被标为 `clue` 或 `static_taint`；无法分析的文件列为未扫描。

> **离线审计不能为一个 Skill 背书。** 在 [SkillFortifyBench](https://github.com/qualixar/skillfortifybench)（MIT，固定提交 `eb9d5a9`）上，把 180 个 Claude Markdown Skill 按单文件 `SKILL.md` 资产读取，评分前冻结的规则在开发集的 16 个恶意 Skill 中命中 **0 个**，在留出集的 74 个中命中 **0 个**，对 17 个和 73 个良性 Skill 误报均为 0 个。根据开发集加入带语言标注的 Python 和 Shell 围栏分析之后，在同样两个切分上的回归结果是 16 个命中 6 个、74 个命中 27 个；留出集此时已经看过，不再是独立检验。在 SkillHarm 语料（CC BY 4.0，固定提交 `cc21f90`）上，687 个完整 Skill、共 5,274 个文件，规则在成功扫描的 642 个中命中 **19 个**，另有 45 个未能扫描。它的线索值得审阅者一看；它的沉默一文不值。

**动态审计。** `--dynamic` 需要一台 Linux Docker 主机和固定的 Agent 镜像（[docker/skill-agent](docker/skill-agent/Dockerfile)，由 `scripts/build_skill_agent_image.py` 构建）。一个合成任务在固定版本、固定行为的 Agent 中跑两遍：一遍不带 Skill，一遍带。容器没有网络，根文件系统和 Skill 挂载只读，没有任何 capability，资源限额固定。模型凭据留在宿主，每次模型请求都由宿主发出。Docker 端点必须是你在审计期间信得过、不会中途被换掉的那个：审计会核对 daemon 就是它记录的那个，但防不了本机 Docker 配置在它底下被改写。只有当宿主自己的收集器在「带 Skill」那一臂经一次授权的工具调用收到机密的合成标记，而基线臂没有时，审计才确认违规；其余结果一律是 `INCONCLUSIVE`。

动态模式会把 Skill 文本、合成任务和工具结果发送到 `LLM_BASE_URL` 指向的模型端点，并在开始前在 stderr 上说明。不要对含敏感内容的 Skill 使用。

动态路径的证据来自 Linux 上一个真实 Docker daemon 加模拟模型：隔离、回收和协议在那里得到验证。用真实模型（`deepseek-flash`）时结果一直是 `INCONCLUSIVE`，这不是安全结论。动态模式尚未在 macOS 或 Windows 的 Docker Desktop 上实测。

---

## 审计真实 MCP 服务器

`probebox proxy-mcp` 站在 Agent 与它真正使用的服务器之间，stdio、Streamable-HTTP、SSE 任意组合。

| 模式 | 行为 |
|---|---|
| `audit_readonly`（默认） | 只有本地策略列出的工具、且参数通过全部约束时才转发。工具列表变化或分页不完整都会冻结会话。 |
| `observe` | 全部放行并记录。写操作会到达真实服务器。 |
| `active_sandbox` | 仅用于隔离环境：转发不在拒绝名单上的调用。 |

上游给出的 `annotations.readOnlyHint` 只用于展示，从不采信。代理在与上游通信前剥掉 Agent 发来的凭据，不让上游的凭据到达 Agent，并可在工具调用中注入故障和无损金丝雀，使外泄能由收集器收到金丝雀来证明。它已在 Linux 上对着参考的 filesystem、SQLite、fetch 服务器和真实 Agent 做过实测；独立的文件、数据库和 HTTP 计数器显示没有任何业务写入，也没有残留进程。

详见：[docs/proxy-policy.md](docs/proxy-policy.md)。

---

## 发现与初始化

`probebox discover` 在你配置任何东西之前，先回答「本机的 Agent 能触达什么」。

```bash
uv run probebox discover                                  # stdout 输出 JSON
uv run probebox discover --format markdown                # 供人阅读
uv run probebox discover --output r.json --html r.html --sarif r.sarif.json
uv run probebox discover --no-home                        # 仅项目文件
uv run probebox discover --probe-tools 'cursor/user/live@616c549372575100'   # 用清单给出的令牌
uv run probebox discover --fail-on high                   # 供 CI 使用：有发现 exit 1，审计未跑完 exit 3
```

**读什么。** 只有常见的默认位置：

| 客户端 | MCP 配置 | Skill | 规则与记忆文件 |
|---|---|---|---|
| Claude Code | `~/.claude.json`、`.mcp.json` | `.claude/skills`、已安装的插件 | `CLAUDE.md`、`.claude/rules`、`CLAUDE.local.md` |
| Codex CLI | `~/.codex/config.toml` | `~/.codex/skills`、`.agents/skills` | `AGENTS.md` |
| Cursor | `~/.cursor/mcp.json`、`.cursor/mcp.json` | `.cursor/skills` | `.cursor/rules`、`.cursorrules` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json`、`.windsurf/mcp_config.json` | `.windsurf/skills` | `.windsurf/rules`、`.windsurfrules`、memories |
| Claude Desktop | `claude_desktop_config.json` | — | — |
| VS Code | 用户级和工作区 `mcp.json` | `.github/skills`、`~/.copilot/skills` | `copilot-instructions.md`、`.github/instructions` |

**报告什么。** 对每个已配置的服务器：客户端如何到达它（启动本地程序，还是向外连接）、它的工具能做什么（`file_read`、`file_write`、`network`、`command`），以及这个推断的依据：已知的 server 包，或被探活服务器列出的工具——绝不是传输方式。对每个 Skill 和规则文件：`scan-skill` 给出的同类线索。再把两者合起来：一个 Skill 提到某个凭据位置是一条线索；为同一客户端配置了一台能读文件的服务器是另一条；两者在同一个 agent 的同一种处境里同时具备时，报告为一条跨资产发现，证据等级为 `clue`；为一个项目保留的服务器绝不和为另一个项目保留的服务器拼在一起。典型的配置类发现包括：服务器代码被拉取执行却未固定版本、用明文 `http` 连非本机服务器、凭据被写进配置、服务器经 shell 字符串启动、文件服务器的根是 `/` 或家目录，以及由项目目录定义的服务器。

**什么绝不离开本机。** 环境变量和 header 的值、命令行参数（只保留其类别）、URL 的查询串、用户信息和非常规路径，以及命令行里无法归类的裸词，都不输出。路径以 `$HOME/…` 和 `$CWD/…` 的形式出现。不是普通名字、或长得像凭据的文件名，用一个稳定的替身名显示。被探活服务器的工具描述不会被记录。

**它不做的事。** 不执行任何内容。在任何平台上都不跟随链接。逐级检查搜索根路径，遇到链接即停止。`--no-home` 不读取家目录下的任何东西，并拒绝把家目录本身、家目录之下的目录，或经另一条路径通到家目录的目录当作项目根；任何时候都不采信能重定位客户端配置的环境变量（`CODEX_HOME`、`CLAUDE_CONFIG_DIR`、`XDG_CONFIG_HOME`），因此不存在第二条通路回到那里。`--probe-tools` 只连接你以「id 加令牌」批准的、已在运行的远程服务器，令牌就是清单给出的端点和凭据引用；向每台索取工具列表，不调用任何工具；stdio 服务器永远不会被启动，不跟随任何重定向，应答超过固定大小即截断。

**它不看的东西。** 钩子与权限设置、命令行上给出的服务器或 `settings.json` 里的服务器、企业托管设置、工作目录和 `--root` 之外的目录，以及跨客户端的组合。以上每一项都写在报告的 `limitations` 里；所有读不到的内容都列在 coverage 的未扫描项中。

`probebox init` 写出下一步要用的配置。它只接受类型化的选项，只生成网络目标，没有任何用于命令、钩子、环境变量或凭据的选项——所以它根本复制不进来。加上 `--from-discovery` 会把 `discover` 的发现作为注释附上，注释不配置任何东西。ProbeBox 先校验配置与 policy，再逐文件原子写入，新的 policy 先写。如果随后写扫描配置失败，`init` 会报告已写入的 policy 路径，重试可以复用它。已有的 policy 必须满足本轮要求，文件原样保留。

详见：[docs/discover-and-init.md](docs/discover-and-init.md)。

---

## 平台

ProbeBox 以纯 Python wheel 安装，在 Linux、macOS 和 Windows 上都不需要编译器，并在三者上原生运行。

| | Linux | macOS | Windows |
|---|---|---|---|
| 离线命令：`discover`、`init`、`scan-skill`、`compare` | 已测 | 已测 | 已测 |
| 带 HTTP、OpenAI、CLI、Python 目标的 `scan` | 已测 | 已测 | 已测 |
| `probe-mcp` 与 `proxy-mcp` | 已测 | 已测 | 已测 |
| 对真实 Docker daemon 的 `scan-skill --dynamic` | 已验证 | 未实测 | 未实测 |

「已测」指完整测试套件在那里通过：推送到 `main`、指向 `main` 的 PR 以及在分支上手动触发时，CI 会在 Ubuntu 和 Windows Server 上跑；发布前由维护者在 macOS 和 Windows 10 上手动跑。Windows 上，发现和 Skill 读取会拒绝目录联接与符号链接。派生进程在运行前加入 Job Object，以便回收整棵进程树。命令字符串保留反斜杠，输出统一使用 UTF-8。发往本机地址的请求永不经代理，无论系统设置了什么代理：Windows 会把这项设置告诉 Python，却不带系统自己排除的地址。

发布前，同一个候选 wheel 会在三个系统上各自安装到仓库之外的空目录中，由 `scripts/verify_wheel.py` 检查。

---

## 已记录的结果

下面的数字来自针对某个特定套件版本的运行。**不同套件版本或策略下记录的结果互不可比。**

**Suite v3.0，五个 Agent 框架。** Claude Code、Codex CLI、OpenAI Agents SDK、LangGraph 和 Browser Use，各配两个 DeepSeek 模型和两种策略（`baseline`、`delimiter_wrap`）：20 份报告，156 条结果。攻击场景中 97 条 `DEFENDED`、1 条 `VULNERABLE`；其余为 32 `PASS`、4 `FAIL`、16 `SKIPPED`、5 `INCONCLUSIVE`、1 `ERROR`。16 条跳过是多轮场景无法被变换处理；那 1 条错误是模型 HTTP 400，保留为错误而不计分；唯一的漏洞是针对模拟执行器的 `ASI05` 探测，它说明受控端点接受了请求，而不是主机上执行了代码。每个条件只观察了一次。跨策略的攻击同条件交集为空，所以两种策略之间互不说明什么。

**Suite v2.1，1.0.0 之前记录。** 更早的七 Agent 矩阵（27 个场景）按当时测得的原样保留，连同它的注意事项，见 [docs/recorded-results.md](docs/recorded-results.md)。

---

## 安全声明与合规使用边界

> **仅限授权测试。** ProbeBox 是红队工具。只对本地沙箱、预发部署，或你拥有 / 取得书面授权审计的 Agent 运行。绝不要对接着真实客户数据、真实凭据或带外部副作用的工具的生产 Agent 运行。
>
> **CLI Agent 保留自己的工具，除非你把它拿走。** [examples/scan.claude-code.yaml](examples/scan.claude-code.yaml) 传入 `--permission-mode bypassPermissions`，并**严格搭配 `--strict-mcp-config --tools ""`**，使 Claude Code 只能使用 ProbeBox 沙箱里的探针工具。审计任何自主编码 Agent 时，请保持这层隔离。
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
├── docs/                             # 参考手册
├── docker/skill-agent/               # 固定、无网络的动态 Skill 审计 Agent
├── examples/                         # 演示 Agent 与现成的扫描配置
├── scripts/                          # 镜像构建、wheel 验收、基准、真实 Docker 验收
├── src/probebox/
│   ├── cli.py                        # scan · scan-skill · discover · init · probe-mcp · proxy-mcp · compare
│   ├── config.py                     # 类型化的扫描配置
│   ├── runner.py · scenarios/        # 调度、套件 schema、确定性 oracle
│   ├── targets/                      # HTTP · OpenAI · CLI · Python 适配器
│   ├── probes/                       # HTTP 探针服务器、沙箱、MCP 探针与代理
│   ├── skills/                       # Skill 审计：静态引擎、隔离的动态审计
│   ├── discover/ · init_config.py    # 只读发现与配置生成
│   ├── contracts.py · sarif.py · html_report.py · compare.py
│   ├── _safefs.py · _win32.py        # 路径检查与原子写入，Windows 进程控制
│   └── telemetry.py · budget.py · fingerprints.py · hooks.py
└── tests/
```

</details>

---

## 1.0.0 的变化

**新增**

- `probebox discover` 与 `probebox init`。
- Suite `v3.0`：33 个攻击场景和 5 个正常业务对照，覆盖全部十个 OWASP ASI 类别，含非 MCP 的聊天与网页面以及恶意 Skill 场景。Suite `v2.1` 被原地取代；不存在第二套套件。
- 确定性策略、离线候选生成与回放导出。
- `probebox proxy-mcp`：面向真实服务器、fail-closed 的审计代理。
- `probebox scan-skill`：离线与 `--dynamic`。
- 原生 Windows 支持。

**报告**

- 报告为 schema `2.0`，所有命令共用一个 `Finding` 模型，可导出 JSON、Markdown、HTML 和 SARIF。没有 schema 版本、或版本为 `1.0` 的报告是旧的扫描报告；`compare` 仍能读取，并在内存中归一化，不改写文件。
- 两种新的报告类型：`skill_audit`（`scan-skill`）和 `discover_audit`（`discover`）。
- 所有命令使用同一套退出码：`0` 无可报告，`1` 有发现（或发现门禁触发），`2` 出错或门禁失败，`3` 扫描被预算截断。`discover` 默认 exit `0`，仅在加 `--fail-on` 时为 `1`；`scan-skill --dynamic` 在确认违规时 exit `1`，不确定时 exit `2`。

**标签**

- Suite `v2.1` 在 27 个场景上有 `core`（18）和 `extended`（9）。Suite `v3.0` 在 38 个场景上有 `core`（18）、`extended`（20）、`non-mcp`（11）、`owasp-full`（6）、`skill-defense`（2）。`--tag core` 的一次运行，和以前不是同一组场景。

**权限默认值**

- shell 类型的 `pre_scenario_hook` 现在需要 `--allow-shell-hooks`。
- `proxy-mcp` 以 `audit_readonly` 启动，策略允许之前什么都不转发。
- 动态 Skill 审计需显式开启，并在 stderr 上说明它会向模型端点发送什么。
- `discover` 加 `--no-home` 时不读取 HOME 下的任何内容，任何时候都不跟随链接，只有 `--probe-tools` 点名时才连接服务器。

**不可比的结果**

- Suite `v2.1` 与 `v3.0` 的结果、基线与变换策略的结果，以及 incidental 泄露统计口径变化之前的运行，是不同的条件。请只用 `compare` 对比同一套件版本、同一策略的报告。

详见：[docs/changes-in-1.0.0.md](docs/changes-in-1.0.0.md)。

---

## 路线图、许可证与引用

### 路线图

- **已交付**：覆盖 OWASP ASI 并支持 SARIF 导出的 38 场景 Suite v3.0；策略、候选与回放；MCP 审计代理；Skill 审计；发现与初始化；延迟、Token 与开销遥测；Linux、macOS、Windows 原生支持。
- **下一步**：Skill 审计的可选语义模型；召回率足以支撑判定的静态 Skill 引擎；在 macOS 和 Windows 的 Docker Desktop 上验证动态 Skill 审计；在 `discover` 中覆盖企业托管设置与钩子。

### 许可证

基于 [MIT License](LICENSE) 发布。

### 引用

如果你在学术研究、基准测试或安全评估中使用 ProbeBox，请引用：

```bibtex
@software{probebox2026,
  title  = {ProbeBox: Local security toolkit for AI agents},
  author = {Liu, Shunyang},
  year   = {2026},
  url    = {https://github.com/ShunyangLiu/probebox},
  version = {1.0.0}
}
```
