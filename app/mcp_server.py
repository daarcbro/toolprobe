"""ToolProbe MCP Server — exposes ToolProbe itself as a pre-flight safety gate for AI agents.

Works in BOTH transports:
1. Streamable HTTP at POST /mcp (mounted directly in FastAPI app/main.py)
2. Local stdio MCP server: `python -m app.mcp_server`
"""
from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from app.demo_servers import DEMO_SERVERS
from app.models import AuditRequest, TargetType
from app.prober import run_audit
from app.wellknown_client import search_wellknown_mcps

SERVER_INFO = {"name": "toolprobe-mcp", "version": "1.0.0"}

MCP_TOOLS = [
    {
        "name": "check_mcp_tool",
        "description": (
            "Pre-flight safety & reliability bouncer for an MCP server. Call this BEFORE plugging an "
            "untrusted MCP server into an AI agent. Tests handshake, schema hygiene, two-stage "
            "tool-poisoning/prompt-injection defense, and (inside a Sandcovery ephemeral sandbox) "
            "bad-input crash resilience. Returns a decisive ALLOW, WARN, or BLOCK verdict with raw proof."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_type": {
                    "type": "string",
                    "enum": ["demo_sandbox", "stdio_command", "remote_url"],
                    "description": (
                        "Type of target: 'demo_sandbox' for built-in test servers, "
                        "'stdio_command' to run an open-source MCP package inside a Sandcovery sandbox, "
                        "or 'remote_url' for non-destructive read-only inspection of a public HTTP MCP endpoint."
                    ),
                },
                "target": {
                    "type": "string",
                    "description": (
                        "Demo ID ('evil-calc-mcp', 'sloppy-notes-mcp', 'clean-weather-mcp'), "
                        "stdio command (e.g. 'npx -y @modelcontextprotocol/server-everything'), "
                        "or remote MCP URL (e.g. 'https://wellknown.network/mcp')."
                    ),
                },
                "use_sandcovery": {
                    "type": "boolean",
                    "description": "When true (default), executes stdio targets inside an isolated Sandcovery ephemeral box.",
                },
                "wellknown_id": {
                    "type": "string",
                    "description": "Optional Wellknown handle/ID to cross-check observed liveness.",
                },
            },
            "required": ["target_type", "target"],
        },
    },
    {
        "name": "search_wellknown_mcp",
        "description": (
            "Discover live remote MCP servers from the Wellknown index (https://wellknown.network/mcp) "
            "so you can inspect them with check_mcp_tool before connecting."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Capability or keyword to search for (e.g. 'weather', 'github', 'docs').",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of results to return (1-15, default 6).",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "list_demo_targets",
        "description": (
            "List ToolProbe's built-in sandboxed demo MCP servers (clean-weather-mcp, sloppy-notes-mcp, "
            "evil-calc-mcp) for instant reproducible ALLOW, WARN, and BLOCK testing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


async def handle_mcp_jsonrpc(message: dict[str, Any]) -> dict[str, Any] | None:
    """Process one MCP JSON-RPC 2.0 request and return a JSON-RPC 2.0 response (or None for notifications)."""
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
                    "ToolProbe is a pre-flight MCP safety & reliability bouncer. Call check_mcp_tool "
                    "before connecting your agent to an unknown MCP server. Always honor BLOCK verdicts."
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

            if tool_name == "check_mcp_tool":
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
    """Run ToolProbe as a standard local stdio MCP server."""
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
