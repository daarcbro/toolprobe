from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class Verdict(str, Enum):
    READY = "READY"
    NEEDS_FIXES = "NEEDS_FIXES"
    NOT_READY = "NOT_READY"


class CheckStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"


class TargetType(str, Enum):
    DEMO_SANDBOX = "demo_sandbox"       # Built-in demo stdio MCP server run inside Sandcovery
    STDIO_COMMAND = "stdio_command"     # Open-source stdio MCP command run inside Sandcovery
    REMOTE_URL = "remote_url"           # Public Streamable-HTTP MCP URL (safe read-only inspection)


class AuditRequest(BaseModel):
    target_type: TargetType = Field(
        default=TargetType.DEMO_SANDBOX,
        description="demo_sandbox, stdio_command, or remote_url",
    )
    target: str = Field(
        ...,
        description=(
            "Demo ID (messy-shop-mcp / fixed-shop-mcp / slow-bloated-crm-mcp), "
            "stdio command, or remote Streamable-HTTP MCP URL."
        ),
    )
    use_sandcovery: bool = Field(
        default=True,
        description="Run stdio probes inside an isolated Sandcovery ephemeral sandbox when available.",
    )
    wellknown_id: Optional[str] = Field(
        default=None,
        description="Optional Wellknown handle/ID to cross-check observed liveness.",
    )
    auth_token: Optional[str] = Field(
        default=None,
        description="Optional Bearer token for HTTP 401/403 remote MCP servers (never stored or returned).",
    )


class BenchmarkRequest(BaseModel):
    use_sandcovery: bool = Field(
        default=True,
        description="Execute both Before (messy) and After (fixed) MCP servers inside Sandcovery ephemeral boxes.",
    )


class Finding(BaseModel):
    severity: Literal["info", "warn", "critical"]
    tool_name: Optional[str] = None
    title: str
    detail: str
    evidence: Optional[Any] = None
    suggested_fix: Optional[str] = None


class ToolCollision(BaseModel):
    tool_a: str
    tool_b: str
    similarity: float
    reason: str


class CheckResult(BaseModel):
    id: str
    name: str
    status: CheckStatus
    score: Optional[int] = None  # 0..100 deterministic check score (None if SKIPPED)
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
    readiness_score: int  # 0..100 transparent weighted average of executed checks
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
    tool_collisions: list[ToolCollision] = Field(default_factory=list)
    checks: list[CheckResult]
    ai_summary: Optional[str] = None
    ai_fixes: list[str] = Field(default_factory=list)
    suggested_manifest_patch: Optional[list[dict[str, Any]]] = None
    readme_badge_markdown: str = ""
    agent_gate_decision: dict[str, Any] = Field(default_factory=dict)


class BenchmarkTaskStep(BaseModel):
    turn: int
    tool_name: str
    arguments: dict[str, Any]
    is_error: bool
    response_chars: int
    response_preview: str


class BenchmarkTaskResult(BaseModel):
    task_id: str
    prompt: str
    expected_summary: str
    passed: bool
    turns_used: int
    had_error: bool
    recovered_from_error: bool
    response_tokens: int
    final_answer: str
    failure_reason: Optional[str] = None
    steps: list[BenchmarkTaskStep] = Field(default_factory=list)


class BenchmarkRunSummary(BaseModel):
    server_id: str
    server_label: str
    readiness_score: int
    verdict: Verdict
    tasks_total: int
    tasks_passed: int
    success_rate_pct: int
    error_count: int
    recovery_count: int
    total_response_tokens: int
    avg_response_tokens_per_task: int
    sandbox: SandboxTelemetry
    tasks: list[BenchmarkTaskResult]


class BeforeAfterBenchmarkReport(BaseModel):
    model_used: str
    ran_at: str
    total_duration_ms: int
    headline: str
    success_rate_delta_pct: int
    token_reduction_pct: int
    before: BenchmarkRunSummary
    after: BenchmarkRunSummary
