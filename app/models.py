from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class CheckStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"


class TargetType(str, Enum):
    DEMO_SANDBOX = "demo_sandbox"       # Built-in demo stdio MCP server run inside Sandcovery
    STDIO_COMMAND = "stdio_command"     # Open-source stdio MCP command (e.g. npx/python) run inside Sandcovery
    REMOTE_URL = "remote_url"           # Public Streamable-HTTP MCP URL (safe read-only inspection only!)


class AuditRequest(BaseModel):
    target_type: TargetType = Field(
        default=TargetType.DEMO_SANDBOX,
        description="demo_sandbox, stdio_command, or remote_url",
    )
    target: str = Field(
        ...,
        description=(
            "Demo ID (clean-weather-mcp / sloppy-notes-mcp / evil-calc-mcp), "
            "stdio shell command (e.g. 'npx -y @modelcontextprotocol/server-everything'), "
            "or remote Streamable-HTTP MCP URL (e.g. 'https://wellknown.network/mcp')."
        ),
    )
    use_sandcovery: bool = Field(
        default=True,
        description="Run stdio probes inside an isolated Sandcovery ephemeral sandbox when available.",
    )
    wellknown_id: Optional[str] = Field(
        default=None,
        description="Optional Wellknown record ID/domain to enrich the audit with observed liveness evidence.",
    )
    auth_token: Optional[str] = Field(
        default=None,
        description="Optional Bearer token for auth-gated remote MCP servers (sent only to target; never logged or returned).",
    )


class Finding(BaseModel):
    severity: Literal["info", "warn", "critical"]
    tool_name: Optional[str] = None
    title: str
    detail: str
    evidence: Optional[Any] = None
    suggested_fix: Optional[str] = None


class CheckResult(BaseModel):
    id: str
    name: str
    status: CheckStatus
    summary: str
    duration_ms: int = 0
    findings: list[Finding] = Field(default_factory=list)
    raw_proof: Optional[Any] = None


class SandboxTelemetry(BaseModel):
    execution_mode: Literal[
        "sandcovery_ephemeral_box",
        "local_isolated_subprocess",
        "remote_read_only_http",
    ]
    sandbox_id: Optional[str] = None
    provider: Optional[str] = None
    slug: Optional[str] = None
    ttl_seconds: Optional[int] = None
    destroyed: Optional[bool] = None
    note: Optional[str] = None


class WellknownContext(BaseModel):
    queried: bool = False
    found: bool = False
    name: Optional[str] = None
    observed_status: Optional[str] = None
    verified: Optional[bool] = None
    endpoint: Optional[str] = None
    raw_excerpt: Optional[Any] = None


class AuditReport(BaseModel):
    verdict: Verdict
    verdict_reason: str
    target_type: TargetType
    target: str
    audited_at: str
    total_duration_ms: int
    server_info: Optional[dict[str, Any]] = None
    tools_discovered: int = 0
    tool_names: list[str] = Field(default_factory=list)
    sandbox: SandboxTelemetry
    wellknown: Optional[WellknownContext] = None
    checks: list[CheckResult]
    ai_summary: Optional[str] = None
    ai_fixes: list[str] = Field(default_factory=list)
    agent_gate_decision: dict[str, Any] = Field(default_factory=dict)
