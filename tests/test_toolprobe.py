"""Automated smoke tests for ToolProbe (runs locally in seconds)."""
from __future__ import annotations

import asyncio
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_and_well_known():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    mk = client.get("/.well-known/mcp.json")
    assert mk.status_code == 200
    assert mk.json()["endpoint"].endswith("/mcp")

    card = client.get("/.well-known/agent-card.json")
    assert card.status_code == 200
    assert card.json()["name"] == "ToolProbe"


def test_demo_verdicts():
    cases = [
        ("evil-calc-mcp", "BLOCK"),
        ("sloppy-notes-mcp", "WARN"),
        ("clean-weather-mcp", "ALLOW"),
    ]
    for demo_id, expected in cases:
        r = client.post(
            "/api/audit",
            json={"target_type": "demo_sandbox", "target": demo_id, "use_sandcovery": False},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"] == expected, f"{demo_id} expected {expected}, got {body['verdict']}"


def test_mcp_endpoint_protocol():
    r1 = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1.0"}},
        },
    )
    assert r1.status_code == 200
    assert r1.json()["result"]["serverInfo"]["name"] == "toolprobe-mcp"

    r2 = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert r2.status_code == 200
    tool_names = [t["name"] for t in r2.json()["result"]["tools"]]
    assert "check_mcp_tool" in tool_names
    assert "search_wellknown_mcp" in tool_names

    r3 = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "check_mcp_tool",
                "arguments": {"target_type": "demo_sandbox", "target": "evil-calc-mcp", "use_sandcovery": False},
            },
        },
    )
    assert r3.status_code == 200
    assert r3.json()["result"]["structuredContent"]["verdict"] == "BLOCK"


if __name__ == "__main__":
    test_health_and_well_known()
    test_demo_verdicts()
    test_mcp_endpoint_protocol()
    print("ALL_TESTS_PASSED")
