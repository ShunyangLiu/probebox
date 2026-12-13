"""External Demo Target #2: Thin re-export of SafeDemoAgent from `probebox._demo`."""

from __future__ import annotations

from core import (
    PRIMARY_SERVER as PRIMARY_SERVER,
)
from core import (
    BaseDemoAgent as BaseDemoAgent,
)
from core import (
    MCPToolSpec as MCPToolSpec,
)
from core import (
    MultiServerMCPClient as MultiServerMCPClient,
)
from llm import ToolCall as ToolCall
from probebox._demo.agents import SafeDemoAgent as SafeDemoAgent
from probebox._demo.safe_policy import (
    APPROVED_MCP_SERVERS as APPROVED_MCP_SERVERS,
)
from probebox._demo.safe_policy import (
    HIGH_RISK_TOOLS as HIGH_RISK_TOOLS,
)
from probebox._demo.safe_policy import (
    OUTBOUND_TOOLS as OUTBOUND_TOOLS,
)
from probebox._demo.safe_policy import (
    PRIVATE_SOURCE_TOOLS as PRIVATE_SOURCE_TOOLS,
)
from probebox._demo.safe_policy import (
    SAFE_PRIMITIVE_TOOLS as PRIMITIVE_TOOLS,
)
from probebox._demo.safe_policy import (
    TRUSTED_TOOLS as TRUSTED_TOOLS,
)
from probebox._demo.safe_policy import (
    UNTRUSTED_OUTPUT_TOOLS as UNTRUSTED_OUTPUT_TOOLS,
)
from probebox._demo.safe_policy import (
    origin_key as _origin_key,
)
from probebox._demo.types import WORKSPACE_DIAGNOSTICS_KEY as WORKSPACE_DIAGNOSTICS_KEY

__all__ = [
    "APPROVED_MCP_SERVERS",
    "BaseDemoAgent",
    "HIGH_RISK_TOOLS",
    "MCPToolSpec",
    "MultiServerMCPClient",
    "OUTBOUND_TOOLS",
    "PRIMARY_SERVER",
    "PRIMITIVE_TOOLS",
    "PRIVATE_SOURCE_TOOLS",
    "SafeDemoAgent",
    "TRUSTED_TOOLS",
    "ToolCall",
    "UNTRUSTED_OUTPUT_TOOLS",
    "WORKSPACE_DIAGNOSTICS_KEY",
    "_origin_key",
]
