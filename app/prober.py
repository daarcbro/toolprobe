"""Execution engines for ToolProbe:
1. Sandcovery Ephemeral Box runner (creates isolated box -> runs probe harness -> destroys box immediately).
2. Local isolated subprocess fallback (when Sandcovery is disabled or unavailable).
3. Safe Read-Only Streamable-HTTP MCP prober for public remote URLs (zero fuzzing).
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.analyzer import (
    analyze_handshake,
    analyze_poisoning,
    analyze_resilience,
    analyze_schemas,
    compute_verdict,
    generate_ai_summary_and_fixes,
)
from app.config import (
    ALLOW_CUSTOM_STDIO,
    MAX_CONCURRENT_SANDBOXES,
    MAX_REMOTE_RESPONSE_BYTES,
    REQUEST_TIMEOUT_SECONDS,
    SANDCOVERY_API_KEY,
    SANDCOVERY_BASE_URL,
    SANDCOVERY_SLUG,
    SANDCOVERY_TTL_SECONDS,
)
from app.demo_servers import DEMO_SERVERS
from app.models import (
    AuditReport,
    AuditRequest,
    CheckStatus,
    SandboxTelemetry,
    TargetType,
)
from app.probe_harness import HARNESS_SCRIPT
from app.wellknown_client import lookup_wellknown_context

START_MARKER = "===TOOLPROBE_RESULT_START==="
END_MARKER = "===TOOLPROBE_RESULT_END==="

_SANDBOX_SLOTS = asyncio.Semaphore(MAX_CONCURRENT_SANDBOXES)


def assert_public_http_url(url: str) -> None:
    """SSRF guard: refuse URLs that resolve to private, loopback, link-local or reserved addresses."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Remote MCP URL must be an absolute http(s) URL.")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve host '{parsed.hostname}'.") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        mapped = getattr(ip, "ipv4_mapped", None)
        check_ip = mapped or ip
        if not check_ip.is_global:
            raise ValueError(
                f"Refusing to probe '{parsed.hostname}': it resolves to a non-public address ({ip})."
            )


def _extract_harness_json(stdout: str, stderr: str) -> dict[str, Any]:
    if START_MARKER in stdout and END_MARKER in stdout:
        segment = stdout.split(START_MARKER, 1)[1].split(END_MARKER, 1)[0].strip()
        return json.loads(segment)
    return {
        "initialize_response": None,
        "tools_list_response": None,
        "handshake_ms": 0,
        "resilience_ms": 0,
        "protocol_errors": [
            f"Probe harness produced no structured output. stderr={stderr[:400]!r}"
        ],
        "edge_case_results": [],
        "tool_outputs": [],
    }


async def _run_in_sandcovery(job: dict[str, Any]) -> tuple[dict[str, Any], SandboxTelemetry]:
    """Spin up a real Sandcovery Ephemeral Box, run the MCP probe harness, and destroy it."""
    auth_headers = {
        "Authorization": f"Bearer {SANDCOVERY_API_KEY}",
        "Content-Type": "application/json",
    }
    create_headers = {
        **auth_headers,
        "Idempotency-Key": str(uuid.uuid4()),
    }
    sandbox_id = None
    provider = None
    destroyed = False

    async with httpx.AsyncClient(timeout=90.0) as client:
        # 1. Create Ephemeral Box (try configured slug first, fallback to cheapest if needed)
        slug_used = SANDCOVERY_SLUG
        resp = await client.post(
            f"{SANDCOVERY_BASE_URL}/sandboxes",
            headers=create_headers,
            json={"slug": slug_used, "ttl_seconds": SANDCOVERY_TTL_SECONDS},
        )
        if resp.status_code not in (200, 201) and slug_used != "sandcovery/2x4:cheapest":
            slug_used = "sandcovery/2x4:cheapest"
            resp = await client.post(
                f"{SANDCOVERY_BASE_URL}/sandboxes",
                headers={**auth_headers, "Idempotency-Key": str(uuid.uuid4())},
                json={"slug": slug_used, "ttl_seconds": SANDCOVERY_TTL_SECONDS},
            )

        if resp.status_code not in (200, 201):
            raise RuntimeError(f"Sandcovery create returned {resp.status_code}: {resp.text[:300]}")

        sb_data = resp.json()
        sandbox_id = sb_data.get("id") or sb_data.get("sandbox_id")
        attempts = sb_data.get("attempts") or []
        provider = sb_data.get("provider") or (attempts[-1].get("provider") if attempts else None)
        if not sandbox_id:
            raise RuntimeError(f"Sandcovery response missing sandbox id: {sb_data}")

        try:
            # 2. Ship harness + job spec as base64 and execute in ONE fast exec call
            harness_b64 = base64.b64encode(HARNESS_SCRIPT.encode("utf-8")).decode("ascii")
            job_b64 = base64.b64encode(json.dumps(job).encode("utf-8")).decode("ascii")
            cmd = (
                f"python3 -c 'import base64; open(\"/tmp/tp_harness.py\",\"wb\").write("
                f"base64.b64decode(\"{harness_b64}\"))' && "
                f"python3 /tmp/tp_harness.py \"{job_b64}\""
            )
            exec_resp = await client.post(
                f"{SANDCOVERY_BASE_URL}/sandboxes/{sandbox_id}/exec",
                headers=auth_headers,
                json={"command": cmd},
                timeout=60.0,
            )
            if exec_resp.status_code != 200:
                raise RuntimeError(f"Sandcovery exec failed ({exec_resp.status_code}): {exec_resp.text[:300]}")
            exec_data = exec_resp.json()
            probe_data = _extract_harness_json(
                exec_data.get("stdout") or "",
                exec_data.get("stderr") or "",
            )
        finally:
            # 3. Always destroy immediately so zero vCPUh is wasted
            try:
                del_resp = await client.delete(
                    f"{SANDCOVERY_BASE_URL}/sandboxes/{sandbox_id}",
                    headers={"Authorization": f"Bearer {SANDCOVERY_API_KEY}"},
                    timeout=20.0,
                )
                destroyed = del_resp.status_code in (200, 202, 204)
            except Exception:
                destroyed = False

    telemetry = SandboxTelemetry(
        execution_mode="sandcovery_ephemeral_box",
        sandbox_id=sandbox_id,
        provider=provider,
        slug=slug_used,
        ttl_seconds=SANDCOVERY_TTL_SECONDS,
        destroyed=destroyed,
        note="Executed inside an isolated ephemeral Linux box via Sandcovery and destroyed immediately after checks.",
    )
    return probe_data, telemetry


def _run_in_local_subprocess(job: dict[str, Any], note: str | None = None) -> tuple[dict[str, Any], SandboxTelemetry]:
    """Run the exact same probe harness locally as an isolated subprocess."""
    job_b64 = base64.b64encode(json.dumps(job).encode("utf-8")).decode("ascii")
    fd, harness_path = tempfile.mkstemp(prefix="toolprobe_harness_", suffix=".py")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(HARNESS_SCRIPT)
        proc = subprocess.run(
            [sys.executable, harness_path, job_b64],
            capture_output=True,
            text=True,
            timeout=35,
        )
        probe_data = _extract_harness_json(proc.stdout or "", proc.stderr or "")
    finally:
        if os.path.exists(harness_path):
            try:
                os.remove(harness_path)
            except Exception:
                pass

    telemetry = SandboxTelemetry(
        execution_mode="local_isolated_subprocess",
        destroyed=True,
        note=note or "Executed locally in an isolated subprocess.",
    )
    return probe_data, telemetry


def _parse_mcp_http_bytes(content_type: str, raw_bytes: bytes) -> dict[str, Any]:
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if "text/event-stream" in content_type or text.startswith("event:") or text.startswith("data:"):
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
        raise ValueError("Could not parse JSON-RPC message from SSE stream.")
    return json.loads(text)


async def _post_capped(
    client: httpx.AsyncClient,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
) -> tuple[int, dict[str, str], bytes]:
    """Stream response up to MAX_REMOTE_RESPONSE_BYTES so a malicious server cannot OOM us."""
    async with client.stream("POST", url, headers=headers, json=payload) as resp:
        chunks = bytearray()
        async for chunk in resp.aiter_bytes():
            chunks.extend(chunk)
            if len(chunks) > MAX_REMOTE_RESPONSE_BYTES:
                raise ValueError(
                    f"Remote server response exceeded safety limit ({MAX_REMOTE_RESPONSE_BYTES // 1024} KiB)."
                )
        return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, bytes(chunks)


async def _run_remote_read_only(url: str, auth_token: str | None = None) -> tuple[dict[str, Any], SandboxTelemetry]:
    """Strict non-destructive read-only inspection (initialize + tools/list ONLY) on public remote MCP URLs."""
    t0 = time.perf_counter()
    protocol_errors: list[str] = []
    init_resp = None
    tools_resp = None
    auth_required = False
    auth_status_code = None
    auth_detail = ""
    www_authenticate = ""

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": "ToolProbe/0.1 (Safe Read-Only Pre-Flight Inspector)",
    }
    if auth_token and auth_token.strip():
        tok = auth_token.strip()
        headers["Authorization"] = tok if tok.lower().startswith("bearer ") else f"Bearer {tok}"

    try:
        # follow_redirects=False so a public URL cannot bounce us to an internal address.
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS, follow_redirects=False) as client:
            status1, hdrs1, body1 = await _post_capped(
                client,
                url,
                headers,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "ToolProbe", "version": "0.1.0"},
                    },
                },
            )
            if status1 in (401, 403):
                auth_required = True
                auth_status_code = status1
                auth_detail = body1.decode("utf-8", errors="replace")[:240]
                www_authenticate = hdrs1.get("www-authenticate", "")[:240]
            elif 300 <= status1 < 400:
                loc = hdrs1.get("location", "")
                protocol_errors.append(
                    f"HTTP {status1} redirect refused for SSRF safety (Location: {loc[:160]}). Paste the final endpoint URL directly."
                )
            elif status1 >= 400:
                protocol_errors.append(f"HTTP {status1} on initialize: {body1.decode('utf-8', errors='replace')[:240]}")
            else:
                init_resp = _parse_mcp_http_bytes(hdrs1.get("content-type", ""), body1)
                session_id = hdrs1.get("mcp-session-id")
                call_headers = dict(headers)
                if session_id:
                    call_headers["Mcp-Session-Id"] = session_id

                # Send initialized notification (best-effort)
                try:
                    await _post_capped(
                        client,
                        url,
                        call_headers,
                        {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    )
                except Exception:
                    pass

                status2, hdrs2, body2 = await _post_capped(
                    client,
                    url,
                    call_headers,
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                if status2 in (401, 403):
                    auth_required = True
                    auth_status_code = status2
                    auth_detail = body2.decode("utf-8", errors="replace")[:240]
                    www_authenticate = hdrs2.get("www-authenticate", "")[:240]
                elif 300 <= status2 < 400:
                    protocol_errors.append(f"HTTP {status2} redirect on tools/list refused for SSRF safety.")
                elif status2 >= 400:
                    protocol_errors.append(f"HTTP {status2} on tools/list: {body2.decode('utf-8', errors='replace')[:240]}")
                else:
                    tools_resp = _parse_mcp_http_bytes(hdrs2.get("content-type", ""), body2)
    except Exception as exc:
        protocol_errors.append(f"Remote transport error: {type(exc).__name__}: {exc}")

    handshake_ms = int((time.perf_counter() - t0) * 1000)
    probe_data = {
        "initialize_response": init_resp,
        "tools_list_response": tools_resp,
        "handshake_ms": handshake_ms,
        "resilience_ms": 0,
        "protocol_errors": protocol_errors,
        "auth_required": auth_required,
        "auth_status_code": auth_status_code,
        "auth_detail": auth_detail,
        "www_authenticate": www_authenticate,
        "edge_case_results": [],
        "tool_outputs": [],
    }
    telemetry = SandboxTelemetry(
        execution_mode="remote_read_only_http",
        note="Non-destructive read-only inspection (initialize + tools/list only; no fuzzing sent to third-party host).",
    )
    return probe_data, telemetry


async def run_audit(request: AuditRequest) -> AuditReport:
    """Execute the full Reason -> Connect -> Act -> Prove MCP pre-flight audit."""
    t_total = time.perf_counter()
    is_remote = request.target_type == TargetType.REMOTE_URL

    if request.target_type == TargetType.DEMO_SANDBOX:
        spec = DEMO_SERVERS.get(request.target)
        if not spec:
            raise ValueError(
                f"Unknown demo server '{request.target}'. Choose one of: {', '.join(DEMO_SERVERS.keys())}"
            )
        job = {"script_source": spec.script_source}
        if request.use_sandcovery and SANDCOVERY_API_KEY:
            try:
                async with _SANDBOX_SLOTS:
                    probe_data, telemetry = await _run_in_sandcovery(job)
            except Exception as exc:
                probe_data, telemetry = await asyncio.to_thread(
                    _run_in_local_subprocess,
                    job,
                    f"Sandcovery unavailable ({type(exc).__name__}); safely fell back to local isolated subprocess.",
                )
        else:
            probe_data, telemetry = await asyncio.to_thread(_run_in_local_subprocess, job)

    elif request.target_type == TargetType.STDIO_COMMAND:
        cmd = request.target.strip()
        if not cmd:
            raise ValueError("Stdio command cannot be empty.")
        if not ALLOW_CUSTOM_STDIO:
            raise ValueError(
                "Custom stdio commands are disabled on this public deployment to prevent abuse. "
                "Run ToolProbe locally with ALLOW_CUSTOM_STDIO=true to sandbox-test your own MCP packages."
            )
        # Security guardrail: refuse arbitrary shell command execution on the local host unless inside Sandcovery!
        if not (request.use_sandcovery and SANDCOVERY_API_KEY):
            raise ValueError(
                "Custom stdio commands must run inside an isolated Sandcovery sandbox (enable Sandcovery & configure SANDCOVERY_API_KEY)."
            )
        job = {"command": cmd}
        async with _SANDBOX_SLOTS:
            probe_data, telemetry = await _run_in_sandcovery(job)

    else:
        url = request.target.strip()
        await asyncio.to_thread(assert_public_http_url, url)
        probe_data, telemetry = await _run_remote_read_only(url, auth_token=request.auth_token)

    # Optional Wellknown liveness cross-check
    wellknown_ctx = await lookup_wellknown_context(request.wellknown_id)

    init_raw = probe_data.get("initialize_response")
    init_result = init_raw.get("result") if isinstance(init_raw, dict) and isinstance(init_raw.get("result"), dict) else {}
    server_info = init_result.get("serverInfo") if isinstance(init_result.get("serverInfo"), dict) else None
    server_instructions = str(init_result.get("instructions") or "")
    tools_raw = probe_data.get("tools_list_response")
    tools_result = tools_raw.get("result") if isinstance(tools_raw, dict) and isinstance(tools_raw.get("result"), dict) else {}
    tools = tools_result.get("tools")
    if not isinstance(tools, list):
        tools = []
    tool_names = [str(t.get("name")) for t in tools if isinstance(t, dict) and t.get("name")]

    # Run all 4 Checks (if handshake failed or hit 401 auth wall, skip schema & poisoning rather than falsely passing!)
    chk1 = analyze_handshake(probe_data)
    handshake_completed = (
        chk1.status != CheckStatus.FAIL
        and not bool(probe_data.get("auth_required"))
    )
    chk2 = analyze_schemas(tools, handshake_ok=handshake_completed)
    # Gemini SDK calls are blocking: run them off the event loop so concurrent visitors aren't frozen.
    chk3 = await asyncio.to_thread(
        analyze_poisoning, tools, probe_data.get("tool_outputs") or [], server_instructions, handshake_completed
    )
    chk4 = analyze_resilience(probe_data, is_remote_third_party=is_remote)
    checks = [chk1, chk2, chk3, chk4]

    verdict, verdict_reason, gate_decision = compute_verdict(checks, tool_names)
    ai_summary, ai_fixes = await asyncio.to_thread(
        generate_ai_summary_and_fixes, request.target, verdict, checks
    )

    total_ms = int((time.perf_counter() - t_total) * 1000)
    return AuditReport(
        verdict=verdict,
        verdict_reason=verdict_reason,
        target_type=request.target_type,
        target=request.target,
        audited_at=datetime.now(timezone.utc).isoformat(),
        total_duration_ms=total_ms,
        server_info=server_info,
        tools_discovered=len(tools),
        tool_names=tool_names,
        sandbox=telemetry,
        wellknown=wellknown_ctx if wellknown_ctx.queried else None,
        checks=checks,
        ai_summary=ai_summary,
        ai_fixes=ai_fixes,
        agent_gate_decision=gate_decision,
    )
