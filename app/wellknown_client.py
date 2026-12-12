"""Client for the Wellknown live agent & MCP server index (https://wellknown.network/mcp).

No account or API key is required for read/discovery operations.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional
import httpx

from app.config import WELLKNOWN_MCP_URL
from app.models import WellknownContext


async def _wellknown_rpc(method: str, params: dict[str, Any], timeout: float = 25.0) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "ToolProbe/0.1 (AgentStack48)",
    }
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        resp = await client.post(WELLKNOWN_MCP_URL, json=payload, headers=headers)
        resp.raise_for_status()
        content_type = resp.headers.get("content-type", "")
        text = resp.text.strip()
        if "text/event-stream" in content_type or text.startswith("event:") or text.startswith("data:"):
            # Extract last JSON data line from SSE stream
            data_lines = [
                line[5:].strip()
                for line in text.splitlines()
                if line.startswith("data:") and line[5:].strip()
            ]
            for raw in reversed(data_lines):
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    continue
            raise ValueError("Unable to parse SSE payload from Wellknown MCP")
        return resp.json()


def _extract_tool_payload(rpc_response: dict[str, Any]) -> Any:
    result = rpc_response.get("result") or {}
    if "structuredContent" in result and result["structuredContent"] is not None:
        return result["structuredContent"]
    content = result.get("content") or []
    texts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
    joined = "\n".join(t for t in texts if t).strip()
    if not joined:
        return result
    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        return joined


def _normalize_agent_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Normalize varying Wellknown record shapes into a clean UI/API dict."""
    endpoints = rec.get("endpoints") or rec.get("urls") or []
    endpoint = (
        rec.get("mcpUrl")
        or rec.get("mcp_url")
        or rec.get("endpoint")
        or rec.get("endpointUrl")
        or rec.get("url")
    )
    if not endpoint and isinstance(endpoints, list):
        for ep in endpoints:
            if isinstance(ep, dict):
                ep_url = ep.get("url") or ep.get("endpoint")
                proto = str(ep.get("protocol", "")).lower()
                if ep_url and ("mcp" in proto or not endpoint):
                    endpoint = ep_url
            elif isinstance(ep, str) and not endpoint:
                endpoint = ep

    observed = rec.get("observed") if isinstance(rec.get("observed"), dict) else {}
    status = (
        rec.get("status")
        or observed.get("status")
        or rec.get("liveness")
        or "unknown"
    )
    return {
        "id": rec.get("id") or rec.get("handle") or rec.get("slug") or rec.get("name") or "unknown",
        "handle": rec.get("handle") or rec.get("slug") or rec.get("id") or "",
        "name": rec.get("name") or rec.get("title") or rec.get("handle") or "Unnamed MCP Server",
        "description": (rec.get("summary") or rec.get("description") or "")[:240],
        "endpoint": endpoint or "",
        "status": str(status),
        "status_reason": rec.get("statusReason") or "",
        "verified": bool(rec.get("claimVerified") or rec.get("verified") or rec.get("claimed") or rec.get("isVerified")),
        "wellknown_url": rec.get("url") or "",
        "protocols": rec.get("protocols") or [],
    }


async def search_wellknown_mcps(
    query: str = "weather",
    limit: int = 8,
    live_only: bool = True,
    remote_only: bool = True,
) -> dict[str, Any]:
    """Discover live MCP servers from Wellknown via its official MCP endpoint."""
    arguments: dict[str, Any] = {
        "query": query.strip() or "weather",
        "protocols": ["mcp"],
        "remoteOnly": remote_only,
        "limit": max(1, min(limit, 15)),
    }
    if live_only:
        arguments["status"] = ["live"]

    try:
        rpc = await _wellknown_rpc(
            "tools/call",
            {"name": "search_agents", "arguments": arguments},
            timeout=25.0,
        )
        payload = _extract_tool_payload(rpc)
        items: list[dict[str, Any]] = []
        raw_list: list[Any] = []
        if isinstance(payload, dict):
            for key in ("agents", "results", "items", "records", "hits", "data"):
                if isinstance(payload.get(key), list):
                    raw_list = payload[key]
                    break
        elif isinstance(payload, list):
            raw_list = payload

        for rec in raw_list:
            if isinstance(rec, dict):
                items.append(_normalize_agent_record(rec))

        # Always include Wellknown's own live MCP server as a guaranteed testable reference if empty
        if not items and isinstance(payload, str):
            urls = re.findall(r"https?://[^\s\)\"'>]+", payload)
            for u in urls[:limit]:
                items.append(
                    {
                        "id": u,
                        "handle": u,
                        "name": u,
                        "description": "Discovered via Wellknown index",
                        "endpoint": u,
                        "status": "live",
                        "verified": False,
                        "protocols": ["mcp"],
                    }
                )

        return {
            "source": WELLKNOWN_MCP_URL,
            "query": arguments["query"],
            "total": payload.get("total", len(items)) if isinstance(payload, dict) else len(items),
            "count": len(items),
            "servers": items,
            "error": None,
        }
    except Exception as exc:
        return {
            "source": WELLKNOWN_MCP_URL,
            "query": arguments["query"],
            "count": 0,
            "servers": [],
            "error": f"Wellknown query failed: {type(exc).__name__}: {exc}",
        }


async def get_wellknown_stats() -> dict[str, Any]:
    """Fetch truthful live index statistics from Wellknown."""
    try:
        rpc = await _wellknown_rpc(
            "tools/call",
            {"name": "index_stats", "arguments": {}},
            timeout=15.0,
        )
        return {"ok": True, "stats": _extract_tool_payload(rpc)}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


async def lookup_wellknown_context(id_or_handle: Optional[str]) -> WellknownContext:
    """Enrich an audit with Wellknown's declared vs. observed liveness evidence."""
    if not id_or_handle or not id_or_handle.strip():
        return WellknownContext(queried=False, found=False)

    handle = id_or_handle.strip()
    try:
        rpc = await _wellknown_rpc(
            "tools/call",
            {"name": "get_agent", "arguments": {"idOrHandle": handle}},
            timeout=15.0,
        )
        payload = _extract_tool_payload(rpc)
        if isinstance(payload, dict) and not payload.get("error"):
            norm = _normalize_agent_record(payload)
            return WellknownContext(
                queried=True,
                found=True,
                name=norm["name"],
                observed_status=norm["status"],
                verified=norm["verified"],
                endpoint=norm["endpoint"] or None,
                raw_excerpt={
                    "id": norm["id"],
                    "status": norm["status"],
                    "verified": norm["verified"],
                    "protocols": norm["protocols"],
                },
            )
        return WellknownContext(queried=True, found=False, raw_excerpt=str(payload)[:300])
    except Exception as exc:
        return WellknownContext(
            queried=True,
            found=False,
            raw_excerpt=f"Wellknown lookup unavailable: {type(exc).__name__}: {exc}",
        )
