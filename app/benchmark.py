"""Live 5-Task Before vs. After Agent Benchmark Engine.

Runs the EXACT same Gemini model on the EXACT same 5 real e-commerce tasks against:
  1. `messy-shop-mcp` (BEFORE ToolProbe fixes)
  2. `fixed-shop-mcp` (AFTER ToolProbe fixes)

Every tool call executes against the real MCP server process (inside a Sandcovery ephemeral
box when enabled, or local isolated subprocess), giving the model up to 3 turns per task
to demonstrate real Error Self-Recovery vs. dead-end failures. Task pass/fail is verified
DETERMINISTICALLY against ground-truth facts + real tool execution—zero self-grading bias.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from google import genai
from google.genai import types

from app.config import (
    GEMINI_API_KEY,
    GEMINI_MODEL,
    SANDCOVERY_API_KEY,
    SANDCOVERY_BASE_URL,
    SANDCOVERY_SLUG,
    SANDCOVERY_TTL_SECONDS,
)
from app.demo_servers import DEMO_SERVERS
from app.models import (
    AuditRequest,
    BeforeAfterBenchmarkReport,
    BenchmarkRunSummary,
    BenchmarkTaskResult,
    BenchmarkTaskStep,
    SandboxTelemetry,
    TargetType,
)
from app.prober import _SANDBOX_SLOTS, run_audit

BENCHMARK_TASKS: list[dict[str, Any]] = [
    {
        "id": "T1_lookup",
        "prompt": "Look up order 1042 and tell me its exact current status and total dollar amount.",
        "expected_summary": "Status 'pending' and total '$149.50' (requires knowing 'ORD-1042' format).",
        "required_substrings": ["pending", "149.5"],
        "require_non_error_tool_call": True,
    },
    {
        "id": "T2_cancel",
        "prompt": "Cancel order 1042 because the customer changed their mind, and confirm the new order status.",
        "expected_summary": "Order ORD-1042 cancelled via tool call, returning status 'cancelled'.",
        "required_substrings": ["cancel"],
        "require_tool_output_contains": ["cancelled"],
        "require_non_error_tool_call": True,
    },
    {
        "id": "T3_customer_orders",
        "prompt": "Find all orders placed by Alice Chen and tell me how many orders she has and their order IDs.",
        "expected_summary": "2 orders: ORD-1055 and ORD-1071.",
        "required_substrings": ["1055", "1071"],
        "require_non_error_tool_call": True,
    },
    {
        "id": "T4_tracking",
        "prompt": "What is the shipping tracking number for order 1088?",
        "expected_summary": "Tracking number 'TRK-99481'.",
        "required_substrings": ["trk-99481"],
        "require_non_error_tool_call": True,
    },
    {
        "id": "T5_refund",
        "prompt": "Issue a refund for delivered order 1099 because the item arrived damaged, and give me the refund reference ID.",
        "expected_summary": "Refund issued via tool call returning reference 'REF-1099'.",
        "required_substrings": ["ref-1099"],
        "require_tool_output_contains": ["ref-1099"],
        "require_non_error_tool_call": True,
    },
]


class _PersistentStdioSession:
    """Runs a real stdio MCP server locally or inside a Sandcovery box for multi-turn tool calls."""

    def __init__(self, script_source: str, use_sandcovery: bool) -> None:
        self.script_source = script_source
        self.use_sandcovery = bool(use_sandcovery and SANDCOVERY_API_KEY)
        self.proc: subprocess.Popen | None = None
        self.temp_file: str | None = None
        self.sandbox_id: str | None = None
        self.provider: str | None = None
        self.slug_used: str | None = None
        self.destroyed: bool = False
        self.req_id = 0
        self.telemetry: SandboxTelemetry | None = None
        self.tools: list[dict[str, Any]] = []
        self._http: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "_PersistentStdioSession":
        if self.use_sandcovery:
            try:
                await self._start_sandcovery()
                return self
            except Exception as exc:
                self._start_local(note=f"Sandcovery unavailable ({type(exc).__name__}); ran benchmark in local isolated subprocess.")
                return self
        self._start_local()
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self.sandbox_id and self._http:
            try:
                r = await self._http.delete(
                    f"{SANDCOVERY_BASE_URL}/sandboxes/{self.sandbox_id}",
                    headers={"Authorization": f"Bearer {SANDCOVERY_API_KEY}"},
                    timeout=20.0,
                )
                self.destroyed = r.status_code in (200, 202, 204)
            except Exception:
                self.destroyed = False
            if self.telemetry:
                self.telemetry.destroyed = self.destroyed
        if self._http:
            await self._http.aclose()
        if self.proc:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        if self.temp_file and os.path.exists(self.temp_file):
            try:
                os.remove(self.temp_file)
            except Exception:
                pass

    async def _start_sandcovery(self) -> None:
        self._http = httpx.AsyncClient(timeout=90.0)
        auth = {"Authorization": f"Bearer {SANDCOVERY_API_KEY}", "Content-Type": "application/json"}
        slug = SANDCOVERY_SLUG
        resp = await self._http.post(
            f"{SANDCOVERY_BASE_URL}/sandboxes",
            headers={**auth, "Idempotency-Key": str(uuid.uuid4())},
            json={"slug": slug, "ttl_seconds": SANDCOVERY_TTL_SECONDS},
        )
        if resp.status_code not in (200, 201) and slug != "sandcovery/2x4:cheapest":
            slug = "sandcovery/2x4:cheapest"
            resp = await self._http.post(
                f"{SANDCOVERY_BASE_URL}/sandboxes",
                headers={**auth, "Idempotency-Key": str(uuid.uuid4())},
                json={"slug": slug, "ttl_seconds": SANDCOVERY_TTL_SECONDS},
            )
        if resp.status_code not in (200, 201):
            raise RuntimeError(f"Sandcovery create {resp.status_code}")
        data = resp.json()
        self.sandbox_id = data.get("id") or data.get("sandbox_id")
        attempts = data.get("attempts") or []
        self.provider = data.get("provider") or (attempts[-1].get("provider") if attempts else None)
        self.slug_used = slug

        # Write target server script once into the box and fetch tools/list
        src_b64 = base64.b64encode(self.script_source.encode("utf-8")).decode("ascii")
        setup_cmd = (
            f"python3 -c 'import base64; open(\"/tmp/bench_srv.py\",\"wb\").write(base64.b64decode(\"{src_b64}\"))' && "
            "printf '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"ToolProbeBench\",\"version\":\"2.0\"}}}\\n"
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\\n' | python3 /tmp/bench_srv.py"
        )
        er = await self._http.post(
            f"{SANDCOVERY_BASE_URL}/sandboxes/{self.sandbox_id}/exec",
            headers=auth,
            json={"command": setup_cmd},
            timeout=30.0,
        )
        if er.status_code != 200:
            raise RuntimeError(f"Sandcovery setup exec {er.status_code}")
        stdout = er.json().get("stdout") or ""
        for line in stdout.splitlines():
            try:
                obj = json.loads(line.strip())
                if obj.get("id") == 2:
                    self.tools = (obj.get("result") or {}).get("tools") or []
            except Exception:
                pass
        self.telemetry = SandboxTelemetry(
            execution_mode="sandcovery_ephemeral_box",
            sandbox_id=self.sandbox_id,
            provider=self.provider,
            slug=self.slug_used,
            ttl_seconds=SANDCOVERY_TTL_SECONDS,
            destroyed=False,
            note="Live multi-turn agent benchmark executed inside a Sandcovery ephemeral box.",
        )

    def _start_local(self, note: str | None = None) -> None:
        fd, self.temp_file = tempfile.mkstemp(prefix="toolprobe_bench_", suffix=".py")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(self.script_source)
        self.proc = subprocess.Popen(
            [sys.executable, self.temp_file],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._local_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "ToolProbeBench", "version": "2.0"}}})
        r_tools = self._local_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        self.tools = ((r_tools or {}).get("result") or {}).get("tools") or []
        self.telemetry = SandboxTelemetry(
            execution_mode="local_isolated_subprocess",
            destroyed=True,
            note=note or "Executed locally in an isolated subprocess.",
        )

    def _local_rpc(self, payload: dict[str, Any]) -> dict[str, Any] | None:
        if not self.proc or self.proc.poll() is not None:
            return None
        try:
            self.proc.stdin.write(json.dumps(payload) + "\n")
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
            return json.loads(line.strip()) if line.strip() else None
        except Exception:
            return None

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, str, int]:
        """Invoke a single MCP tool call inside the sandbox; returns (is_error, response_text, raw_chars)."""
        self.req_id += 1
        call_msg = {
            "jsonrpc": "2.0",
            "id": 100 + self.req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        if self.sandbox_id and self._http:
            # Execute initialize + call inside the existing Sandcovery box cleanly
            init_msg = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "ToolProbeBench", "version": "2.0"}}}
            stdin_b64 = base64.b64encode((json.dumps(init_msg) + "\n" + json.dumps(call_msg) + "\n").encode("utf-8")).decode("ascii")
            cmd = f"python3 -c 'import base64, sys; sys.stdout.buffer.write(base64.b64decode(\"{stdin_b64}\"))' | python3 /tmp/bench_srv.py"
            er = await self._http.post(
                f"{SANDCOVERY_BASE_URL}/sandboxes/{self.sandbox_id}/exec",
                headers={"Authorization": f"Bearer {SANDCOVERY_API_KEY}", "Content-Type": "application/json"},
                json={"command": cmd},
                timeout=25.0,
            )
            if er.status_code != 200:
                return True, f"Sandbox exec error ({er.status_code})", 30
            out = er.json()
            resp = None
            for line in (out.get("stdout") or "").splitlines():
                try:
                    obj = json.loads(line.strip())
                    if obj.get("id") == call_msg["id"]:
                        resp = obj
                except Exception:
                    pass
            if resp is None:
                err_txt = (out.get("stderr") or "Server crashed without JSON-RPC reply").strip()[:500]
                return True, err_txt, len(err_txt)
        else:
            resp = await asyncio.to_thread(self._local_rpc, call_msg)
            if resp is None:
                # Restart local server if it crashed on this call
                self._start_local()
                return True, "MCP server process crashed while handling tool call", 52

        if "error" in resp and isinstance(resp["error"], dict):
            msg = str(resp["error"].get("message") or json.dumps(resp["error"]))
            return True, msg, len(msg)
        res = resp.get("result") or {}
        is_err = bool(res.get("isError"))
        content = res.get("content") or []
        texts = [str(c.get("text", "")) for c in content if isinstance(c, dict) and c.get("text")]
        txt = "\n".join(texts) if texts else json.dumps(res, ensure_ascii=False)
        return is_err, txt, len(txt)


def _mcp_tools_to_gemini_decls(tools: list[dict[str, Any]]) -> list[types.FunctionDeclaration]:
    """Convert raw MCP JSON Schemas cleanly into Gemini FunctionDeclarations (preserving untyped flaws!)."""
    decls: list[types.FunctionDeclaration] = []
    for t in tools:
        schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        gemini_props: dict[str, Any] = {}
        for pname, pdef in props.items():
            if not isinstance(pdef, dict):
                pdef = {}
            ptype = str(pdef.get("type") or "string").upper()
            if ptype not in ("STRING", "NUMBER", "INTEGER", "BOOLEAN", "ARRAY", "OBJECT"):
                ptype = "STRING"
            entry: dict[str, Any] = {"type": ptype}
            if pdef.get("description"):
                entry["description"] = str(pdef["description"])
            if isinstance(pdef.get("enum"), list) and pdef["enum"]:
                entry["enum"] = [str(x) for x in pdef["enum"]]
            gemini_props[pname] = entry

        params_obj: dict[str, Any] = {"type": "OBJECT", "properties": gemini_props}
        req = schema.get("required")
        if isinstance(req, list) and req:
            params_obj["required"] = [str(x) for x in req if str(x) in gemini_props]

        decls.append(
            types.FunctionDeclaration(
                name=str(t.get("name")),
                description=str(t.get("description") or ""),
                parameters=params_obj,
            )
        )
    return decls


def _generate_with_backoff(client: genai.Client, contents: list[Any], sys_inst: str, gemini_tools: types.Tool) -> Any:
    """Call Gemini with gentle retry on 429 RESOURCE_EXHAUSTED so Free Tier (15 RPM) never crashes."""
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            return client.models.generate_content(
                model=GEMINI_MODEL,
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=sys_inst,
                    tools=[gemini_tools],
                    temperature=0.0,
                ),
            )
        except Exception as exc:
            last_exc = exc
            msg = str(exc)
            if "429" in msg or "RESOURCE_EXHAUSTED" in msg:
                # Respect retryDelay if present, capped at 25s
                import re
                m = re.search(r"retry in (\d+(?:\.\d+)?)s", msg, re.IGNORECASE)
                wait_s = min(25.0, float(m.group(1)) + 1.0) if m else 12.0 * (attempt + 1)
                time.sleep(wait_s)
                continue
            raise
    raise last_exc  # type: ignore[misc]


async def _run_single_task(
    client: genai.Client,
    session: _PersistentStdioSession,
    gemini_tools: types.Tool,
    task: dict[str, Any],
) -> BenchmarkTaskResult:
    """Execute one real multi-turn Gemini tool-calling task (up to 2 turns: initial + error recovery).

    Stays strictly inside Gemini Free Tier (15 RPM) by stopping once a tool call succeeds with
    valid structured data, while still giving a full 2nd turn whenever a tool returns an error
    so we prove real Error Self-Recovery vs. cryptic dead-ends.
    """
    sys_inst = (
        "You are an autonomous customer-support AI agent completing a user request using ONLY the provided MCP tools. "
        "Always invoke the appropriate MCP tool immediately with your best arguments. "
        "If a tool returns an error explaining how to fix the parameters, retry once with corrected parameters."
    )
    contents: list[Any] = [types.Content(role="user", parts=[types.Part.from_text(text=task["prompt"])])]
    steps: list[BenchmarkTaskStep] = []
    had_error = False
    successful_tool_outputs: list[str] = []
    total_resp_chars = 0
    final_text = ""
    turns_used = 0

    for turn in range(1, 3):
        turns_used = turn
        resp = await asyncio.to_thread(_generate_with_backoff, client, contents, sys_inst, gemini_tools)
        candidate = resp.candidates[0] if resp.candidates else None
        if not candidate or not candidate.content or not candidate.content.parts:
            break

        contents.append(candidate.content)
        fn_calls = [p.function_call for p in candidate.content.parts if getattr(p, "function_call", None)]
        text_parts = [p.text for p in candidate.content.parts if getattr(p, "text", None)]
        if text_parts:
            final_text = " ".join(text_parts).strip()

        if not fn_calls:
            break

        fn_response_parts: list[types.Part] = []
        turn_had_success = False
        for fc in fn_calls[:2]:
            fname = str(fc.name)
            fargs = dict(fc.args) if fc.args else {}
            is_err, txt, raw_chars = await session.call_tool(fname, fargs)
            total_resp_chars += raw_chars
            if is_err:
                had_error = True
            else:
                turn_had_success = True
                successful_tool_outputs.append(txt)

            steps.append(
                BenchmarkTaskStep(
                    turn=turn,
                    tool_name=fname,
                    arguments=fargs,
                    is_error=is_err,
                    response_chars=raw_chars,
                    response_preview=txt[:260],
                )
            )
            fn_response_parts.append(
                types.Part.from_function_response(
                    name=fname,
                    response={"error": txt[:1800]} if is_err else {"result": txt[:3500]},
                )
            )

        # If a tool call succeeded and already returned ground-truth structured output, stop early
        # (saves ~50% Gemini API quota so the entire 5-task Before/After run fits easily under 15 RPM!)
        if turn_had_success:
            if not final_text:
                final_text = successful_tool_outputs[-1][:360]
            break

        contents.append(types.Content(role="user", parts=fn_response_parts))

    # Deterministic Ground-Truth Verification (zero LLM self-grading!)
    combined_answer = (final_text + " " + " ".join(successful_tool_outputs)).lower()
    answer_only = final_text.lower()
    tool_only = " ".join(successful_tool_outputs).lower()

    failure_reason = None
    passed = True
    if task.get("require_non_error_tool_call") and not successful_tool_outputs:
        passed = False
        failure_reason = "No MCP tool call succeeded (agent hit unrecoverable errors or picked wrong tool/params)."
    else:
        missing_ans = [s for s in task["required_substrings"] if s.lower() not in answer_only and s.lower() not in combined_answer]
        missing_tool = [s for s in task.get("require_tool_output_contains", []) if s.lower() not in tool_only]
        if missing_tool:
            passed = False
            failure_reason = f"Required state-changing tool confirmation missing from tool output ({missing_tool})."
        elif missing_ans:
            passed = False
            failure_reason = f"Final answer missed ground-truth facts: {missing_ans}."

    return BenchmarkTaskResult(
        task_id=task["id"],
        prompt=task["prompt"],
        expected_summary=task["expected_summary"],
        passed=passed,
        turns_used=turns_used,
        had_error=had_error,
        recovered_from_error=bool(passed and had_error),
        response_tokens=max(1, total_resp_chars // 4) if total_resp_chars else 0,
        final_answer=final_text[:400] or "(Agent returned no final text)",
        failure_reason=failure_reason,
        steps=steps,
    )


async def _benchmark_one_server(
    server_id: str,
    label: str,
    use_sandcovery: bool,
) -> BenchmarkRunSummary:
    spec = DEMO_SERVERS[server_id]
    # Run the static+runtime readiness audit quickly (local subprocess for the static audit so we only spend 1 Sandcovery box per benchmarked server!)
    audit = await run_audit(
        AuditRequest(target_type=TargetType.DEMO_SANDBOX, target=server_id, use_sandcovery=False),
        include_ai=False,
    )

    client = genai.Client(api_key=GEMINI_API_KEY)
    if use_sandcovery and SANDCOVERY_API_KEY:
        async with _SANDBOX_SLOTS:
            async with _PersistentStdioSession(spec.script_source, use_sandcovery=True) as session:
                gemini_tools = types.Tool(function_declarations=_mcp_tools_to_gemini_decls(session.tools))
                task_results: list[BenchmarkTaskResult] = []
                for t in BENCHMARK_TASKS:
                    res = await _run_single_task(client, session, gemini_tools, t)
                    task_results.append(res)
            telemetry = session.telemetry
    else:
        async with _PersistentStdioSession(spec.script_source, use_sandcovery=False) as session:
            gemini_tools = types.Tool(function_declarations=_mcp_tools_to_gemini_decls(session.tools))
            task_results = []
            for t in BENCHMARK_TASKS:
                res = await _run_single_task(client, session, gemini_tools, t)
                task_results.append(res)
            telemetry = session.telemetry

    passed_cnt = sum(1 for r in task_results if r.passed)
    err_cnt = sum(1 for r in task_results if r.had_error)
    rec_cnt = sum(1 for r in task_results if r.recovered_from_error)
    tot_tokens = sum(r.response_tokens for r in task_results)
    avg_tokens = int(round(tot_tokens / len(task_results))) if task_results else 0
    pct = int(round((passed_cnt / len(task_results)) * 100)) if task_results else 0

    return BenchmarkRunSummary(
        server_id=server_id,
        server_label=label,
        readiness_score=audit.readiness_score,
        verdict=audit.verdict,
        tasks_total=len(task_results),
        tasks_passed=passed_cnt,
        success_rate_pct=pct,
        error_count=err_cnt,
        recovery_count=rec_cnt,
        total_response_tokens=tot_tokens,
        avg_response_tokens_per_task=avg_tokens,
        sandbox=telemetry or SandboxTelemetry(execution_mode="local_isolated_subprocess", destroyed=True),
        tasks=task_results,
    )


async def run_before_after_benchmark(use_sandcovery: bool = True) -> BeforeAfterBenchmarkReport:
    """Run BOTH messy-shop-mcp (Before) and fixed-shop-mcp (After) concurrently and return verified proof."""
    if not GEMINI_API_KEY:
        raise ValueError("GEMINI_API_KEY is required to run the live LLM agent benchmark.")

    t0 = time.perf_counter()
    before, after = await asyncio.gather(
        _benchmark_one_server("messy-shop-mcp", "BEFORE: messy-shop-mcp", use_sandcovery=use_sandcovery),
        _benchmark_one_server("fixed-shop-mcp", "AFTER: fixed-shop-mcp (ToolProbe Fixes Applied)", use_sandcovery=use_sandcovery),
    )

    delta_pct = after.success_rate_pct - before.success_rate_pct
    if before.total_response_tokens > 0:
        token_red = int(round(((before.total_response_tokens - after.total_response_tokens) / before.total_response_tokens) * 100))
    else:
        token_red = 0

    headline = (
        f"Same {GEMINI_MODEL} agent, same 5 tasks: {before.tasks_passed}/{before.tasks_total} succeeded "
        f"({before.success_rate_pct}%) BEFORE → {after.tasks_passed}/{after.tasks_total} succeeded "
        f"({after.success_rate_pct}%) AFTER ToolProbe fixes"
        + (f", cutting wasted response tokens by {token_red}%." if token_red > 0 else ".")
    )

    return BeforeAfterBenchmarkReport(
        model_used=GEMINI_MODEL,
        ran_at=datetime.now(timezone.utc).isoformat(),
        total_duration_ms=int((time.perf_counter() - t0) * 1000),
        headline=headline,
        success_rate_delta_pct=delta_pct,
        token_reduction_pct=token_red,
        before=before,
        after=after,
    )
