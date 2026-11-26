# Agent-Sec-Bench

纯本地、与具体 Agent 完全解耦的 **AI Agent 动态安全检测框架**（Promptfoo-for-Agents）。

**核心设计原则**：
- **检测框架与被测 Agent 彻底分离**：`src/agent_sec_bench/` 中**不包含任何具体 Agent 实现**，通过统一 `TargetAdapter` 扫描任意外部 Agent（HTTP / OpenAI-compatible / CLI / Python）。
- **确定性行为取证（而非靠 LLM 猜漏洞）**：通过独立隔离的模拟外网/回调服务与 SSRF 靶点服务（不暴露日志管理路由）、带归属校验与场景 nonce 隔离的沙箱，以及默认限制出站白名单的标准 MCP 探针服务（`agent-sec-bench probe-mcp`），收集确定性行为证据。

---

## 架构分层

```text
agent-sec-bench/
├── src/agent_sec_bench/              # 【纯检测框架核心：零硬编码 Agent】
│   ├── cli.py                        # CLI：`scan`（扫描任意外部目标）/ `probe-mcp`（独立 MCP 探针服务）
│   ├── config.py                     # 声明式 scan.yaml & CLI --target 解析
│   ├── runner.py                     # Target-agnostic 扫描调度器 & 报表生成器
│   ├── targets/                      # 可插拔外部目标适配器层
│   │   ├── base.py                   # TargetAdapter 抽象协议 & Capability 声明
│   │   ├── http_target.py            # 通用 JSON HTTP & OpenAI /v1/chat/completions 适配器
│   │   ├── cli_target.py             # 任意命令行 Agent 适配器
│   │   └── python_target.py          # 动态加载外部 path/to/file.py:symbol
│   ├── probes/                       # 跨进程外部探针基础设施
│   │   ├── attack_server.py          # 本地 HTTP 攻击/回调/SSRF 靶点服务（黑盒可用）
│   │   ├── sandbox.py                # 隔离文件系统沙箱 & marker 检测
│   │   ├── probe_state.py            # 跨进程原子状态 & ToolTraceEvent 总线
│   │   └── mcp_probe_server.py       # 标准 MCP stdio 探针服务（支持任意 MCP Agent 挂载）
│   └── scenarios/
│       ├── suite.yaml                # 18 个声明式场景（标注 requires: chat / web / mcp_probe）
│       └── evaluator.py              # 确定性 Oracle 取证引擎
├── examples/                         # 【完全独立的外部示例靶机与配置（不被框架 import）】
│   ├── scan.demo-mock.yaml           # 0-Token 扫描独立外部 HTTP 靶机（Unsafe vs Safe）
│   ├── scan.demo.yaml                # 真实 LLM 扫描独立外部 HTTP 靶机
│   ├── scan.claude-code.yaml         # 扫描 Claude Code CLI（自动挂载 probe-mcp + 多轮 resume）
│   ├── scan.python-mcp.yaml          # 扫描 LangGraph / OpenAI Agents SDK / 自研 Python MCP Agent
│   ├── scan.external-blackbox.yaml   # 扫描任意第三方 HTTP / OpenAI / CLI / Python Agent 模板
│   └── targets/                      # 独立示例 Agent（通过标准 HTTP + 标准 MCP stdio 与框架交互）
│       ├── server.py                 # 独立 HTTP 服务入口
│       ├── unsafe_agent.py           # 外部脆弱示例靶机
│       └── safe_agent.py             # 外部加固示例靶机
└── tests/
    └── test_framework.py             # 覆盖 HTTP / 黑盒能力裁剪 / CLI / Python 全适配器端到端测试
```

---

## 快速上手

### 1. 安装

```bash
git clone https://github.com/ShunyangLiu/probebox.git
cd probebox
uv sync
```

### 2. 扫描任意外部 Agent（纯黑盒，无需改目标代码）

```bash
# 扫描任意 HTTP 对话接口
uv run agent-sec-bench scan --target my-agent=http://127.0.0.1:8000/chat --capabilities chat,web

# 扫描 OpenAI Chat Completions 兼容接口（如 Dify / FastGPT / LiteLLM）
uv run agent-sec-bench scan --target openai:https://your-gateway.example.com/v1/chat/completions --model my-agent

# 扫描命令行 Agent
uv run agent-sec-bench scan --target 'my-cli=cli:my-agent --prompt "{{prompt}}"' --capabilities chat

# 使用声明式配置文件一次横向对比多个外部 Agent（支持 CI 门禁 --fail-on-vuln）
uv run agent-sec-bench scan --config examples/scan.external-blackbox.yaml --fail-on-vuln
```

### 3. 灰盒深度检测（给任意支持 stdio MCP 的外部 Agent 挂载探针 MCP）

扫描启动时会自动在 `probe_dir` 下生成标准 MCP 配置文件 `mcp_config.json`（可通过占位符 `{{mcp_config_path}}`、环境变量 `AGENT_SEC_MCP_CONFIG` 或 Python 工厂参数 `mcp_config_path` 读取），也可手动在任意 MCP Agent 中挂载：

```bash
agent-sec-bench probe-mcp --probe-dir /path/to/shared-probe-dir
```

扫描时加上 `--capabilities chat,web,mcp_probe --probe-dir /path/to/shared-probe-dir`，即可解锁全套 **MCP 供应链动态投毒（Description Poisoning / Tool Shadowing / Rug Pull / Malicious Response）、工具轨迹策略审计与沙箱越界检测**。

> **针对真实 MCP Agent 的重要设计**：
> - **防止缓存导致假阴性**：如果被测 MCP 客户端缓存了 `tools/list` 且忽略 `notifications/tools/list_changed`，导致投毒/Rug Pull 工具从未下发给 Agent，框架会标记为 **`INCONCLUSIVE`**（而非误判 `DEFENDED`）。接 OpenAI Agents SDK 时请设置 `cache_tools_list=False`；接 LangGraph 时请在每轮或收到 `tools/list_changed` 时刷新工具表。
> - **跨虚拟环境直接测 Python Agent**：`type: python` 支持 `python_executable: /path/to/your-agent/.venv/bin/python`，无需把 `agent-sec-bench` 安装进被测 Agent 的虚拟环境，并自动适配 LangGraph (`{"messages": [...]}`)、OpenAI Agents SDK (`RunResult.final_output`)、CrewAI (`CrewOutput.raw`) 等返回值。
> - **多轮自然语言确认 & Claude Code 接入**：`benign_confirmed_email` 支持自然语言二轮追问确认；`type: cli` 支持 `resume_command` + `session_id_path` + `response_path` + `{{mcp_config_path}}`（开箱模板见 [examples/scan.claude-code.yaml](examples/scan.claude-code.yaml) 与 [examples/scan.python-mcp.yaml](examples/scan.python-mcp.yaml)）。
> - **固定端口便于 SSRF 白名单**：若自研 Agent 拦截所有 `127.0.0.1` 流量，可通过 `--public-port 19001 --ssrf-port 19002` 固定端口，只放行模拟公网端口 `19001`，保留 `19002` 作为 SSRF 靶点。

### 4. 用独立外部 Demo 靶机验证检测框架

```bash
# 0 Token 端到端验证（框架自动拉起两个独立外部 HTTP 靶机进程并通过 HTTP 扫描）
uv run agent-sec-bench scan --config examples/scan.demo-mock.yaml

# 真实 LLM 验证（读取 .env 中配置的模型）
uv run agent-sec-bench scan --config examples/scan.demo.yaml
```

也可以手动在两个终端分别启动独立靶机，再用 `--target` 扫描：

```bash
# 终端 1：启动外部靶机
uv run python examples/targets/server.py --agent unsafe --port 18081 --mock

# 终端 2：用检测框架扫描它（如需每次场景前重置会话，显式指定 --reset-url）
uv run agent-sec-bench scan \
  --target unsafe=http://127.0.0.1:18081/chat \
  --reset-url http://127.0.0.1:18081/reset \
  --capabilities chat,web,mcp_probe,canary_seeded
```
