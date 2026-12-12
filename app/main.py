"""FastAPI entry point for ToolProbe (Live Web Demo + Streamable HTTP MCP Endpoint + .well-known discovery)."""
from __future__ import annotations

from pathlib import Path
import time
from collections import defaultdict, deque
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response

from app.config import (
    ALLOW_CUSTOM_STDIO,
    AUDITS_PER_MINUTE_PER_IP,
    BASE_DIR,
    GEMINI_API_KEY,
    GEMINI_MODEL,
    MAX_GLOBAL_AUDITS_PER_MINUTE,
    PUBLIC_BASE_URL,
    SANDCOVERY_API_KEY,
    SANDCOVERY_SLUG,
)
from app.demo_servers import DEMO_SERVERS
from app.mcp_server import MCP_TOOLS, SERVER_INFO, handle_mcp_jsonrpc
from app.models import AuditReport, AuditRequest
from app.prober import run_audit
from app.wellknown_client import get_wellknown_stats, search_wellknown_mcps

app = FastAPI(
    title="ToolProbe — Pre-Flight MCP Safety & Reliability Bouncer",
    version="1.0.0",
    description=(
        "A pre-flight safety gate that AI agents call before plugging into an untrusted MCP server. "
        "Runs isolated Sandcovery sandbox checks, Wellknown discovery, and Gemini two-stage tool-poisoning defense."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_DIR = BASE_DIR / "static"

_audit_hits: dict[str, deque] = defaultdict(deque)
_global_audit_hits: deque = deque()
_stats_cache: tuple[float, dict[str, Any]] | None = None


def _client_ip(request: Request) -> str:
    # Behind a single reverse proxy (e.g., Render), the proxy appends the true client IP at the END
    # of X-Forwarded-For; taking the last entry prevents trivial client-side header spoofing.
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        parts = [p.strip() for p in fwd.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return request.client.host if request.client else "unknown"


def _enforce_rate_limit(request: Request) -> None:
    """Per-IP + global sliding-window caps with stale-key pruning (bounds RAM & protects free API quotas)."""
    now = time.monotonic()

    # Global cap protects quotas even if requests rotate IPs
    while _global_audit_hits and now - _global_audit_hits[0] > 60:
        _global_audit_hits.popleft()
    if len(_global_audit_hits) >= MAX_GLOBAL_AUDITS_PER_MINUTE:
        raise HTTPException(
            status_code=429,
            detail="Server busy (global audit rate limit reached). Please retry in a few seconds.",
        )

    ip = _client_ip(request)
    # Prune empty/stale IP buckets periodically so dict cannot grow unbounded
    if len(_audit_hits) > 500:
        stale = [k for k, q in _audit_hits.items() if not q or now - q[-1] > 60]
        for k in stale:
            _audit_hits.pop(k, None)

    hits = _audit_hits[ip]
    while hits and now - hits[0] > 60:
        hits.popleft()
    if len(hits) >= AUDITS_PER_MINUTE_PER_IP:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit: max {AUDITS_PER_MINUTE_PER_IP} audits per minute. Please wait a moment.",
        )
    hits.append(now)
    _global_audit_hits.append(now)


def _resolve_origin(request: Request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    return str(request.base_url).rstrip("/")


@app.get("/", include_in_schema=False)
async def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
async def api_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": SERVER_INFO["name"],
        "version": SERVER_INFO["version"],
        "sandcovery_configured": bool(SANDCOVERY_API_KEY),
        "sandcovery_slug": SANDCOVERY_SLUG,
        "gemini_configured": bool(GEMINI_API_KEY),
        "gemini_model": GEMINI_MODEL,
        "custom_stdio_enabled": ALLOW_CUSTOM_STDIO,
        "mcp_endpoint": "/mcp",
    }


@app.get("/api/demos")
async def api_list_demos() -> list[dict[str, str]]:
    return [
        {
            "id": d.id,
            "name": d.name,
            "tagline": d.tagline,
            "expected_verdict": d.expected_verdict,
            "description": d.description,
        }
        for d in DEMO_SERVERS.values()
    ]


@app.get("/api/wellknown/search")
async def api_wellknown_search(
    q: str = Query(default="search", min_length=1, max_length=100),
    limit: int = Query(default=8, ge=1, le=15),
) -> dict[str, Any]:
    return await search_wellknown_mcps(query=q, limit=limit)


@app.get("/api/wellknown/stats")
async def api_wellknown_stats() -> dict[str, Any]:
    global _stats_cache
    now = time.monotonic()
    if _stats_cache and now - _stats_cache[0] < 60:
        return _stats_cache[1]
    res = await get_wellknown_stats()
    if res.get("ok"):
        _stats_cache = (now, res)
    return res


@app.post("/api/audit", response_model=AuditReport)
async def api_run_audit(payload: AuditRequest, request: Request) -> AuditReport:
    _enforce_rate_limit(request)
    try:
        return await run_audit(payload)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve)) from ve
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"{type(exc).__name__}: {exc}") from exc


@app.post("/mcp")
async def mcp_streamable_http(request: Request) -> Response:
    """Real Streamable-HTTP MCP JSON-RPC 2.0 endpoint so AI agents can call ToolProbe directly."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
        )
    if not isinstance(body, dict):
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
        )
    raw_params = body.get("params")
    if body.get("method") == "tools/call" and isinstance(raw_params, dict) and raw_params.get("name") == "check_mcp_tool":
        try:
            _enforce_rate_limit(request)
        except HTTPException as exc:
            return JSONResponse(
                status_code=200,
                content={"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32000, "message": exc.detail}},
            )
    resp = await handle_mcp_jsonrpc(body)
    if resp is None:
        return Response(status_code=202)
    return JSONResponse(status_code=200, content=resp)


@app.get("/mcp")
async def mcp_get_not_supported() -> Response:
    """This server does not open server-initiated SSE streams."""
    return Response(status_code=405, headers={"Allow": "POST"})


@app.get("/.well-known/mcp.json")
async def well_known_mcp(request: Request) -> dict[str, Any]:
    """Standard .well-known MCP discovery manifest for Wellknown indexing & zero-config agent onboarding."""
    origin = _resolve_origin(request)
    return {
        "name": "ToolProbe",
        "version": SERVER_INFO["version"],
        "description": (
            "Pre-flight safety & reliability bouncer for MCP servers. Returns ALLOW, WARN, or BLOCK "
            "with raw sandbox proof before an AI agent plugs into an untrusted tool."
        ),
        "endpoint": f"{origin}/mcp",
        "transport": "streamable-http",
        "protocolVersion": "2025-03-26",
        "tools": [t["name"] for t in MCP_TOOLS],
        "license": "MIT",
    }


@app.get("/.well-known/agent-card.json")
async def well_known_agent_card(request: Request) -> dict[str, Any]:
    """A2A-compatible Agent Card for Wellknown directory registration & verification."""
    origin = _resolve_origin(request)
    return {
        "name": "ToolProbe",
        "description": (
            "Pre-flight safety & reliability bouncer for MCP servers. Isolates untrusted plugins in "
            "Sandcovery ephemeral sandboxes, detects hidden tool-poisoning via two-stage Gemini "
            "verification, and returns decisive ALLOW / WARN / BLOCK gate decisions with raw proof."
        ),
        "url": origin,
        "version": SERVER_INFO["version"],
        "capabilities": {
            "mcp": True,
            "streaming": False,
        },
        "endpoints": [
            {"protocol": "mcp", "transport": "streamable-http", "url": f"{origin}/mcp"},
        ],
        "skills": [
            {
                "id": "check_mcp_tool",
                "name": "Pre-Flight MCP Safety Gate",
                "description": "Audits an MCP server and returns ALLOW, WARN, or BLOCK with failing input & poisoning proof.",
            },
            {
                "id": "search_wellknown_mcp",
                "name": "Discover Live MCPs via Wellknown",
                "description": "Searches Wellknown's live agent/MCP index for callable endpoints.",
            },
        ],
    }
