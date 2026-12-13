"""Automated test suite for ToolProbe v2 (Agent-Usability Auditor + Live Before/After Benchmark)."""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ.setdefault("AUDITS_PER_MINUTE_PER_IP", "1000")
os.environ.setdefault("MAX_GLOBAL_AUDITS_PER_MINUTE", "1000")

from fastapi.testclient import TestClient

from app import analyzer, main as app_main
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


def test_demo_usability_verdicts():
    cases = [
        ("messy-shop-mcp", "NOT_READY"),
        ("slow-bloated-crm-mcp", "NEEDS_FIXES"),
        ("fixed-shop-mcp", "READY"),
    ]
    scores = {}
    for demo_id, expected in cases:
        r = client.post(
            "/api/audit",
            json={"target_type": "demo_sandbox", "target": demo_id, "use_sandcovery": False},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["verdict"] == expected, f"{demo_id} expected {expected}, got {body['verdict']} (score={body['readiness_score']})"
        scores[demo_id] = body["readiness_score"]
        if demo_id == "messy-shop-mcp":
            assert len(body["tool_collisions"]) >= 1, "Expected Tool-Confusion Matrix to catch get_order <-> fetch_orders!"
            assert body["readme_badge_markdown"].startswith("![ToolProbe")
    assert scores["fixed-shop-mcp"] > scores["messy-shop-mcp"] + 30


def test_tool_confusion_matrix():
    tools = [
        {"name": "get_order", "description": "Get order.", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "fetch_orders", "description": "Fetch orders.", "inputSchema": {"type": "object", "properties": {}}},
    ]
    cols = analyzer.detect_tool_collisions(tools)
    assert len(cols) == 1
    assert cols[0].similarity >= 0.5

    # Explicit disambiguation should clear the collision
    clear_tools = [
        {"name": "lookup_order_by_id", "description": "Use this for exact ID lookup. Do not use for name search.", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "list_customer_orders", "description": "Only use for searching by customer name instead of order ID.", "inputSchema": {"type": "object", "properties": {}}},
    ]
    assert analyzer.detect_tool_collisions(clear_tools) == []


def test_error_recoverability_scoring():
    bad_probe = {
        "edge_case_results": [
            {"tool_name": "t", "case": "empty", "server_crashed": False, "timed_out": False, "is_error": True, "response_text": "Error 500"},
            {"tool_name": "t", "case": "bad", "server_crashed": False, "timed_out": False, "is_error": True, "response_text": "Traceback (most recent call last):\n  File \"x.py\", line 1, in <module>"},
        ]
    }
    res_bad = analyzer.analyze_error_recoverability(bad_probe, is_remote_third_party=False)
    assert res_bad.status == analyzer.CheckStatus.FAIL
    assert res_bad.score == 0

    good_probe = {
        "edge_case_results": [
            {"tool_name": "t", "case": "empty", "server_crashed": False, "timed_out": False, "is_error": True, "response_text": "Invalid parameter 'order_id': expected format 'ORD-XXXX' (example: 'ORD-1042')."},
        ]
    }
    res_good = analyzer.analyze_error_recoverability(good_probe, is_remote_third_party=False)
    assert res_good.status == analyzer.CheckStatus.PASS
    assert res_good.score == 100


def test_mcp_endpoint_protocol_and_edge_cases():
    r1 = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
    )
    assert r1.status_code == 200
    assert r1.json()["result"]["serverInfo"]["name"] == "toolprobe-mcp"

    r2 = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = [t["name"] for t in r2.json()["result"]["tools"]]
    assert "audit_mcp_usability" in tool_names
    assert "run_before_after_benchmark" in tool_names

    # Omitted arguments on zero-arg tool -> valid per MCP spec
    r3 = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_demo_targets"}})
    assert r3.status_code == 200
    assert len(r3.json()["result"]["structuredContent"]["demos"]) == 3

    # Non-dict params -> clean JSON-RPC -32602 (never 500)
    r4 = client.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": ["bad"]})
    assert r4.status_code == 200
    assert r4.json()["error"]["code"] == -32602


def test_ssrf_and_stdio_guard_and_rate_limit():
    for bad in ["http://127.0.0.1:8000/mcp", "http://localhost/mcp", "http://169.254.169.254/latest/meta-data"]:
        r = client.post("/api/audit", json={"target_type": "remote_url", "target": bad})
        assert r.status_code == 400

    r_stdio = client.post("/api/audit", json={"target_type": "stdio_command", "target": "echo hi", "use_sandcovery": True})
    assert r_stdio.status_code == 400
    assert "disabled" in r_stdio.json()["detail"].lower()

    # Auth-required & failed handshake skip uninspected checks (no false PASS!)
    c1 = analyzer.analyze_handshake_and_latency({"auth_required": True, "auth_status_code": 401})
    c2, _ = analyzer.analyze_descriptions_and_confusion([], handshake_ok=False)
    c5 = analyzer.analyze_bloat([], [], handshake_ok=False)
    assert c1.status == analyzer.CheckStatus.WARN
    assert c2.status == analyzer.CheckStatus.SKIPPED
    assert c5.status == analyzer.CheckStatus.SKIPPED

    # Rate limiter rejects 3rd request even with spoofed X-Forwarded-For left-hand IPs
    orig_ip, orig_gl = app_main.AUDITS_PER_MINUTE_PER_IP, app_main.MAX_GLOBAL_AUDITS_PER_MINUTE
    app_main._audit_hits.clear(); app_main._global_audit_hits.clear()
    app_main.AUDITS_PER_MINUTE_PER_IP = 2
    app_main.MAX_GLOBAL_AUDITS_PER_MINUTE = 10
    try:
        for i in range(2):
            r = client.post("/api/audit", headers={"X-Forwarded-For": f"1.2.3.{i}, 203.0.113.7"}, json={"target_type": "demo_sandbox", "target": "fixed-shop-mcp", "use_sandcovery": False})
            assert r.status_code == 200
        r3 = client.post("/api/audit", headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.7"}, json={"target_type": "demo_sandbox", "target": "fixed-shop-mcp", "use_sandcovery": False})
        assert r3.status_code == 429
    finally:
        app_main.AUDITS_PER_MINUTE_PER_IP, app_main.MAX_GLOBAL_AUDITS_PER_MINUTE = orig_ip, orig_gl
        app_main._audit_hits.clear(); app_main._global_audit_hits.clear()


if __name__ == "__main__":
    test_health_and_well_known()
    test_demo_usability_verdicts()
    test_tool_confusion_matrix()
    test_error_recoverability_scoring()
    test_mcp_endpoint_protocol_and_edge_cases()
    test_ssrf_and_stdio_guard_and_rate_limit()
    print("ALL_V2_TESTS_PASSED")
