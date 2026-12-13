"""ToolProbe MCP Server — exposes ToolProbe itself as an Agent-Usability Auditor over MCP.

Works in BOTH transports:
1. Streamable HTTP at POST /mcp (mounted in app/main.py)
2. Local stdio MCP server: `python -m app.mcp_server`
"""
from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from app.benchmark import run_before_after_benchmark
from app.demo_servers import DEMO_SERVERS
from app.models import AuditRequest, TargetType
from app.prober import run_audit
from app.wellknown_client import search_wellknown_mcps

SERVER_INFO = {"name": "toolprobe-mcp", "version": "2.0.0"}

MCP_TOOLS = [
    {
        "name": "audit_mcp_usability",
        "description": (
            "Audit whether an AI agent will actually succeed when calling an MCP server. "
            "Tests 5 dimensions: (1) Handshake & Latency, (2) Description Clarity & Tool-Confusion Matrix, "
            "(3) Schema vs. Runtime Behavior in a Sandcovery sandbox, (4) Error Recoverability, and "
            "(5) Manifest & Response Bloat. Returns READY, NEEDS_FIXES, or NOT_READY plus rewritten schemas."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_type": {
                    "type": "string",
                    "enum": ["demo_sandbox", "stdio_command", "remote_url"],
                    "description": (
                        "Use 'demo_sandbox' for built-in test servers, 'stdio_command' for sandboxed local packages, "
                        "or 'remote_url' for safe read-only inspection of a public HTTP MCP URL."
                    ),
                },
                "target": {
                    "type": "string",
                    "description": (
                        "Demo ID ('messy-shop-mcp', 'fixed-shop-mcp', 'slow-bloated-crm-mcp'), "
                        "stdio command, or remote MCP URL (e.g. 'https://wellknown.network/mcp')."
                    ),
                },
                "use_sandcovery": {
                    "type": "boolean",
                    "description": "When true (default), runs stdio tests inside a Sandcovery ephemeral box.",
                },
                "wellknown_id": {
                    "type": "string",
                    "description": "Optional Wellknown handle/ID to attach observed liveness context.",
                },
            },
            "required": ["target_type", "target"],
        },
    },
    {
        "name": "run_before_after_benchmark",
        "description": (
            "Run the live 5-task Gemini agent benchmark comparing messy-shop-mcp (BEFORE) against "
            "fixed-shop-mcp (AFTER ToolProbe fixes) to prove task success-rate improvement and token reduction."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "use_sandcovery": {
                    "type": "boolean",
                    "description": "When true (default), runs both benchmarked servers inside Sandcovery boxes.",
                }
            },
        },
    },
    {
        "name": "search_wellknown_mcp",
        "description": (
            "Discover live remote MCP servers from Wellknown (https://wellknown.network/mcp) so you can "
            "audit their agent ergonomics and context-token bloat with audit_mcp_usability."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Keyword to search in Wellknown (e.g. 'weather', 'docs', 'github').",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum results to return (1–15, default 6).",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "list_demo_targets",
        "description": (
            "List ToolProbe's built-in sandboxed demo MCP servers (messy-shop-mcp, fixed-shop-mcp, "
            "slow-bloated-crm-mcp) for instant reproducible NOT_READY, READY, and NEEDS_FIXES audits."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


async def handle_mcp_jsonrpc(message: dict[str, Any]) -> dict[str, Any] | None:
    req_id = message.get("id")
    method = message.get("method", "")
    raw_params = message.get("params")
    if raw_params is not None and not isinstance(raw_params, dict):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Invalid params: 'params' must be a JSON object."},
        }
    params = raw_params or {}

    if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": (
                    "ToolProbe audits whether an AI agent will succeed with an MCP server (clarity, tool collisions, "
                    "schema-vs-behavior, error recoverability, response bloat) and provides a live 5-task Before/After benchmark."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments") if "arguments" in params else {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be a JSON object."},
            }

        try:
            if tool_name == "list_demo_targets":
                demos = [
                    {
                        "id": d.id,
                        "name": d.name,
                        "expected_verdict": d.expected_verdict,
                        "tagline": d.tagline,
                    }
                    for d in DEMO_SERVERS.values()
                ]
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"demos": demos}, indent=2)}],
                        "structuredContent": {"demos": demos},
                    },
                }

            if tool_name == "search_wellknown_mcp":
                query = args.get("query")
                if not isinstance(query, str) or not query.strip():
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid params: 'query' must be a non-empty string."},
                    }
                raw_limit = args.get("limit", 6)
                if raw_limit is None:
                    limit = 6
                elif isinstance(raw_limit, bool) or not isinstance(raw_limit, (int, float, str)):
                    raise ValueError("Invalid params: 'limit' must be an integer between 1 and 15.")
                else:
                    try:
                        limit = int(raw_limit)
                    except ValueError as exc:
                        raise ValueError("Invalid params: 'limit' must be an integer between 1 and 15.") from exc
                res = await search_wellknown_mcps(query=query, limit=limit)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                        "structuredContent": res,
                    },
                }

            if tool_name == "audit_mcp_usability":
                t_type = args.get("target_type")
                target = args.get("target")
                if t_type not in ("demo_sandbox", "stdio_command", "remote_url"):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": "Invalid params: 'target_type' must be demo_sandbox, stdio_command, or remote_url.",
                        },
                    }
                if not isinstance(target, str) or not target.strip():
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid params: 'target' must be a non-empty string."},
                    }
                audit_req = AuditRequest(
                    target_type=TargetType(t_type),
                    target=target.strip(),
                    use_sandcovery=bool(args.get("use_sandcovery", True)),
                    wellknown_id=args.get("wellknown_id"),
                )
                report = await run_audit(audit_req)
                payload = report.model_dump(mode="json")
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "structuredContent": payload,
                    },
                }

            if tool_name == "run_before_after_benchmark":
                bench = await run_before_after_benchmark(use_sandcovery=bool(args.get("use_sandcovery", True)))
                payload = bench.model_dump(mode="json")
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "structuredContent": payload,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
            }
        except ValueError as ve:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(ve)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"ToolProbe execution error: {type(exc).__name__}: {exc}"},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


async def _stdio_main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp = await handle_mcp_jsonrpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(_stdio_main())
