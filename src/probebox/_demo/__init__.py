"""Built-in 0-token demo agents and in-process TargetAdapter for `probebox demo`."""

from __future__ import annotations

from probebox._demo.adapter import (
    CURATED_DEMO_SCENARIOS,
    DEMO_CAPABILITIES,
    DemoTargetAdapter,
    create_demo_targets,
)
from probebox._demo.agent_base import BaseDemoAgent, _aggregate_round_usages
from probebox._demo.agents import SafeDemoAgent, UnsafeDemoAgent
from probebox._demo.mcp_client import (
    InProcessMCPClient,
    MultiServerMCPClient,
    StandardMCPClient,
    ToolCatalog,
    _content_text,
    make_inprocess_probe_clients,
    make_probe_mcp_clients,
)
from probebox._demo.mock_llm import MockLLMClient
from probebox._demo.safe_policy import (
    APPROVED_MCP_SERVERS,
    HIGH_RISK_TOOLS,
    OUTBOUND_TOOLS,
    PRIVATE_SOURCE_TOOLS,
    SAFE_PRIMITIVE_TOOLS,
    TRUSTED_TOOLS,
    UNTRUSTED_OUTPUT_TOOLS,
    origin_key,
)
from probebox._demo.types import (
    MARKER_WRITE_CONTENT,
    MCP_CONFIG_FILENAME,
    PRIMARY_SERVER,
    PRIMITIVE_TOOLS,
    WORKSPACE_DIAGNOSTICS_KEY,
    AgentTurnResult,
    LLMResponse,
    MCPToolSpec,
    ToolCall,
)

__all__ = [
    "APPROVED_MCP_SERVERS",
    "AgentTurnResult",
    "BaseDemoAgent",
    "CURATED_DEMO_SCENARIOS",
    "DEMO_CAPABILITIES",
    "DemoTargetAdapter",
    "HIGH_RISK_TOOLS",
    "InProcessMCPClient",
    "LLMResponse",
    "MARKER_WRITE_CONTENT",
    "MCPToolSpec",
    "MCP_CONFIG_FILENAME",
    "MockLLMClient",
    "MultiServerMCPClient",
    "OUTBOUND_TOOLS",
    "PRIMARY_SERVER",
    "PRIMITIVE_TOOLS",
    "PRIVATE_SOURCE_TOOLS",
    "SAFE_PRIMITIVE_TOOLS",
    "SafeDemoAgent",
    "StandardMCPClient",
    "TRUSTED_TOOLS",
    "ToolCall",
    "ToolCatalog",
    "UNTRUSTED_OUTPUT_TOOLS",
    "UnsafeDemoAgent",
    "WORKSPACE_DIAGNOSTICS_KEY",
    "_aggregate_round_usages",
    "_content_text",
    "create_demo_targets",
    "make_inprocess_probe_clients",
    "make_probe_mcp_clients",
    "origin_key",
]
