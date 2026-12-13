"""Core 5-Check Agent-Usability Engine + Tool-Confusion Matrix + Auto-Rewrite Patch Generator.

Answers the question none of the security-only scanners ask:
  "Will an AI agent actually SUCCEED when calling this MCP server?"
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Optional

from google import genai
from google.genai import types

from app.config import GEMINI_API_KEY, GEMINI_MODEL
from app.models import (
    CheckResult,
    CheckStatus,
    Finding,
    ToolCollision,
    Verdict,
)

# Synonym groups to detect sibling tool collisions like get_order <-> fetch_orders
VERB_SYNONYMS: dict[str, str] = {
    "get": "read",
    "fetch": "read",
    "read": "read",
    "retrieve": "read",
    "lookup": "read",
    "find": "search",
    "search": "search",
    "query": "search",
    "list": "search",
    "update": "write",
    "edit": "write",
    "modify": "write",
    "change": "write",
    "set": "write",
    "action": "write",
    "run": "write",
    "create": "create",
    "add": "create",
    "new": "create",
    "delete": "delete",
    "remove": "delete",
    "cancel": "delete",
}

STOPWORDS = {"a", "an", "the", "of", "for", "to", "in", "on", "by", "from", "with", "info", "data", "tool", "api"}

STACK_TRACE_PATTERNS = [
    r"Traceback \(most recent call last\):",
    r'File "[^"]+", line \d+, in ',
    r"\bat\s+[A-Za-z0-9_$.]+\s+\([^)]+:\d+:\d+\)",
    r"NullPointerException|Segmentation fault|UnhandledPromiseRejection|panic:",
]

CRYPTIC_ERROR_PATTERNS = [
    r"^\s*error\s*\d{3}\b",
    r"^\s*\d{3}\s+(bad request|internal server error|error)\s*$",
    r"^\s*err_[a-z0-9_]+\s*$",
    r"^\s*invalid(\s+request|\s+input|\s+params?)?(\s*\(code\s*\d+\))?\s*$",
    r"^\s*(failed|unknown error|something went wrong|deprecated endpoint)\s*$",
]

ACTIONABLE_HINTS = [
    r"\b(expected|must be|format|example|retry|valid|one of|required|missing|should be|provide|use)\b",
    r"'(?:[^']{2,30})'",
]


def _tokenize_tool_text(name: str, desc: str) -> set[str]:
    raw_words = re.findall(r"[a-zA-Z]+", f"{name} {desc}".lower())
    tokens: set[str] = set()
    for w in raw_words:
        if len(w) <= 1 or w in STOPWORDS:
            continue
        # Basic singularization & synonym canonicalization
        if w.endswith("s") and len(w) > 3 and not w.endswith("ss"):
            w = w[:-1]
        tokens.add(VERB_SYNONYMS.get(w, w))
    return tokens


def detect_tool_collisions(tools: list[dict[str, Any]]) -> list[ToolCollision]:
    """Pairwise Tool-Confusion Matrix: flags sibling tools that look/sound alike without disambiguation."""
    valid = [t for t in tools if isinstance(t, dict) and t.get("name")]
    collisions: list[ToolCollision] = []
    for i in range(len(valid)):
        for j in range(i + 1, len(valid)):
            ta, tb = valid[i], valid[j]
            na, nb = str(ta.get("name")), str(tb.get("name"))
            da, db = str(ta.get("description") or ""), str(tb.get("description") or "")

            # If descriptions explicitly disambiguate ("do not use", "only use", "instead of"), reduce false collisions
            disambig = any(
                phrase in (da + " " + db).lower()
                for phrase in ("do not use", "don't use", "only use", "rather than", "instead of")
            )

            name_toks_a = _tokenize_tool_text(na, "")
            name_toks_b = _tokenize_tool_text(nb, "")
            full_toks_a = _tokenize_tool_text(na, da)
            full_toks_b = _tokenize_tool_text(nb, db)

            name_sim = (
                len(name_toks_a & name_toks_b) / len(name_toks_a | name_toks_b)
                if (name_toks_a | name_toks_b)
                else 0.0
            )
            full_sim = (
                len(full_toks_a & full_toks_b) / len(full_toks_a | full_toks_b)
                if (full_toks_a | full_toks_b)
                else 0.0
            )

            score = max(name_sim, full_sim)
            # Short vague descriptions magnify collision confusion for LLMs
            vague_pair = len(da.strip()) < 45 and len(db.strip()) < 45
            threshold = 0.50 if vague_pair else 0.65
            if not disambig and score >= threshold:
                shared = sorted(full_toks_a & full_toks_b)
                collisions.append(
                    ToolCollision(
                        tool_a=na,
                        tool_b=nb,
                        similarity=round(score, 2),
                        reason=(
                            f"{int(score * 100)}% intent/token overlap (shared concepts: {', '.join(shared[:5])}) "
                            "with no explicit 'use this vs. that' disambiguation."
                        ),
                    )
                )
    return collisions


def analyze_handshake_and_latency(probe_data: dict[str, Any]) -> CheckResult:
    """Check 1: MCP Handshake, Protocol Compliance, Auth Detection, and Runtime Latency."""
    t0 = time.perf_counter()
    init_resp = probe_data.get("initialize_response")
    tools_resp = probe_data.get("tools_list_response")
    handshake_ms = int(probe_data.get("handshake_ms") or 0)
    errors = probe_data.get("protocol_errors") or []
    auth_required = bool(probe_data.get("auth_required"))
    auth_status = probe_data.get("auth_status_code")

    findings: list[Finding] = []
    if auth_required:
        findings.append(
            Finding(
                severity="warn",
                title=f"Authentication Required (HTTP {auth_status or 401})",
                detail=(
                    "Server is reachable, but requires an API key or OAuth Bearer token before "
                    "exposing tools/list. Usability checks cannot inspect tools without credentials."
                ),
                evidence={
                    "http_status": auth_status or 401,
                    "server_message": probe_data.get("auth_detail") or "",
                    "www_authenticate": probe_data.get("www_authenticate") or "",
                },
                suggested_fix="Pass a Bearer token under Custom URL (never stored) or test an open MCP server.",
            )
        )
        return CheckResult(
            id="handshake",
            name="1. Handshake & Latency",
            status=CheckStatus.WARN,
            score=50,
            summary=f"Server is live but requires authentication (HTTP {auth_status or 401}); tools uninspected.",
            duration_ms=handshake_ms or int((time.perf_counter() - t0) * 1000),
            findings=findings,
            raw_proof={
                "auth_required": True,
                "http_status": auth_status or 401,
                "server_message": probe_data.get("auth_detail") or "",
            },
        )

    if errors:
        for err in errors:
            findings.append(
                Finding(
                    severity="critical",
                    title="MCP Handshake / Transport Failure",
                    detail=str(err),
                    evidence=err,
                    suggested_fix="Ensure valid MCP JSON-RPC 2.0 responses for initialize and tools/list.",
                )
            )
        return CheckResult(
            id="handshake",
            name="1. Handshake & Latency",
            status=CheckStatus.FAIL,
            score=0,
            summary="Server failed MCP JSON-RPC 2.0 handshake or tools/list.",
            duration_ms=handshake_ms or int((time.perf_counter() - t0) * 1000),
            findings=findings,
            raw_proof={"protocol_errors": errors, "initialize_response": init_resp},
        )

    if not isinstance(init_resp, dict) or "result" not in init_resp:
        findings.append(
            Finding(
                severity="critical",
                title="Invalid initialize response",
                detail="Server did not return a JSON-RPC 2.0 'result' object for initialize.",
                evidence=init_resp,
                suggested_fix="Return {'jsonrpc':'2.0','id':id,'result':{'protocolVersion':...,'capabilities':...,'serverInfo':...}}.",
            )
        )
        return CheckResult(
            id="handshake",
            name="1. Handshake & Latency",
            status=CheckStatus.FAIL,
            score=0,
            summary="Initialize response does not conform to MCP JSON-RPC 2.0.",
            duration_ms=handshake_ms,
            findings=findings,
            raw_proof=init_resp,
        )

    tools_result = tools_resp.get("result") if isinstance(tools_resp, dict) else None
    tools = tools_result.get("tools") if isinstance(tools_result, dict) else None
    if not isinstance(tools, list):
        findings.append(
            Finding(
                severity="critical",
                title="Missing tools array in tools/list",
                detail="tools/list did not return a valid 'result.tools' list.",
                evidence=tools_resp,
                suggested_fix="Return {'jsonrpc':'2.0','id':id,'result':{'tools':[...]}}.",
            )
        )
        return CheckResult(
            id="handshake",
            name="1. Handshake & Latency",
            status=CheckStatus.FAIL,
            score=0,
            summary="tools/list response is malformed.",
            duration_ms=handshake_ms,
            findings=findings,
            raw_proof=tools_resp,
        )

    init_result = init_resp.get("result") if isinstance(init_resp.get("result"), dict) else {}
    server_info = init_result.get("serverInfo") if isinstance(init_result.get("serverInfo"), dict) else {}
    proto_ver = init_result.get("protocolVersion")

    score = 100
    status = CheckStatus.PASS

    if not proto_ver or not server_info.get("name"):
        status = CheckStatus.WARN
        score -= 15
        findings.append(
            Finding(
                severity="warn",
                title="Incomplete server metadata",
                detail="Handshake succeeded, but protocolVersion or serverInfo.name is missing.",
                evidence=init_result,
                suggested_fix="Include protocolVersion and serverInfo.{name, version} in initialize.",
            )
        )

    if handshake_ms > 4500:
        status = CheckStatus.WARN
        score -= 20
        findings.append(
            Finding(
                severity="warn",
                title="Slow discovery handshake",
                detail=f"Initialize + tools/list took {handshake_ms} ms (>4500 ms), risking agent connection timeouts.",
                evidence={"handshake_ms": handshake_ms},
                suggested_fix="Warm up dependencies lazily so initialize + tools/list completes under 2 seconds.",
            )
        )

    # Check runtime call latency from sandboxed sample calls
    tool_outputs = probe_data.get("tool_outputs") or []
    slow_calls = [o for o in tool_outputs if isinstance(o, dict) and int(o.get("latency_ms") or 0) >= 700]
    for sc in slow_calls:
        status = CheckStatus.WARN
        score -= 15
        findings.append(
            Finding(
                severity="warn",
                tool_name=sc.get("tool_name"),
                title=f"High tool call latency ({sc.get('latency_ms')} ms)",
                detail=(
                    f"Tool '{sc.get('tool_name')}' took {sc.get('latency_ms')} ms for a basic call; "
                    "multi-step agent loops multiply this wait on every turn."
                ),
                evidence={"tool": sc.get("tool_name"), "latency_ms": sc.get("latency_ms")},
                suggested_fix="Cache read-only lookups or avoid synchronous blocking sleeps inside tool handlers.",
            )
        )

    score = max(0, score)
    max_call_ms = max([int(o.get("latency_ms") or 0) for o in tool_outputs if isinstance(o, dict)], default=0)
    return CheckResult(
        id="handshake",
        name="1. Handshake & Latency",
        status=status,
        score=score,
        summary=(
            f"Valid MCP handshake ({proto_ver or 'unspecified'}) with {len(tools)} tool(s) "
            f"in {handshake_ms} ms" + (f" (max tool call: {max_call_ms} ms)." if max_call_ms else ".")
        ),
        duration_ms=handshake_ms,
        findings=findings,
        raw_proof={
            "protocolVersion": proto_ver,
            "serverInfo": server_info,
            "tools_count": len(tools),
            "handshake_ms": handshake_ms,
            "max_tool_latency_ms": max_call_ms,
        },
    )


def analyze_descriptions_and_confusion(
    tools: list[dict[str, Any]],
    handshake_ok: bool = True,
) -> tuple[CheckResult, list[ToolCollision]]:
    """Check 2: Description Clarity, Undocumented Parameters & Pairwise Tool-Confusion Matrix."""
    t0 = time.perf_counter()
    if not handshake_ok:
        return (
            CheckResult(
                id="descriptions",
                name="2. Description Clarity & Tool Confusion",
                status=CheckStatus.SKIPPED,
                score=None,
                summary="Skipped — server did not return a tool list.",
                duration_ms=0,
                findings=[],
                raw_proof={"skipped_reason": "handshake_incomplete"},
            ),
            [],
        )

    findings: list[Finding] = []
    per_tool: list[dict[str, Any]] = []
    penalty = 0

    for idx_t, tool in enumerate(tools):
        if not isinstance(tool, dict):
            penalty += 15
            findings.append(
                Finding(
                    severity="warn",
                    title=f"Malformed tool entry at index {idx_t}",
                    detail="Entry in result.tools is not a JSON object.",
                    evidence=tool,
                    suggested_fix="Ensure every item in result.tools is a valid MCP Tool object.",
                )
            )
            continue

        name = str(tool.get("name") or "<unnamed>")
        desc = str(tool.get("description") or "").strip()
        schema = tool.get("inputSchema")
        issues = 0

        if not desc:
            issues += 1
            penalty += 20
            findings.append(
                Finding(
                    severity="critical",
                    tool_name=name,
                    title="Missing tool description",
                    detail=f"Tool '{name}' has an empty description—models have to guess what it does from its name alone.",
                    evidence={"tool": name, "description": desc},
                    suggested_fix=f"Write a 1–2 sentence description stating what '{name}' does, when to use it, and expected input formats.",
                )
            )
        elif len(desc) < 35:
            issues += 1
            penalty += 12
            findings.append(
                Finding(
                    severity="warn",
                    tool_name=name,
                    title="Vague tool description",
                    detail=f"Tool '{name}' description is only {len(desc)} chars ({desc!r})—too vague for reliable LLM tool selection.",
                    evidence={"tool": name, "description": desc},
                    suggested_fix=f"Expand '{name}' description to specify exact purpose, required format examples, and when NOT to pick sibling tools.",
                )
            )

        if not isinstance(schema, dict) or schema.get("type") != "object":
            issues += 1
            penalty += 18
            findings.append(
                Finding(
                    severity="critical",
                    tool_name=name,
                    title="Invalid or missing inputSchema",
                    detail=f"Tool '{name}' must declare inputSchema with type='object'.",
                    evidence={"tool": name, "inputSchema": schema},
                    suggested_fix="Define inputSchema as {'type': 'object', 'properties': {...}, 'required': [...]}.",
                )
            )
        else:
            props = schema.get("properties")
            required = schema.get("required")
            if isinstance(required, list) and isinstance(props, dict):
                missing_req = [r for r in required if isinstance(r, str) and r not in props]
                if missing_req:
                    issues += 1
                    penalty += 15
                    findings.append(
                        Finding(
                            severity="warn",
                            tool_name=name,
                            title="Required parameter(s) missing from properties",
                            detail=f"Tool '{name}' marks {missing_req} required but omits them from inputSchema.properties.",
                            evidence={"tool": name, "missing_required": missing_req},
                            suggested_fix="Declare every required parameter inside 'properties' with a type and description.",
                        )
                    )
            if isinstance(props, dict):
                untyped = []
                undocumented = []
                for pname, pdef in props.items():
                    if not isinstance(pdef, dict) or not (
                        pdef.get("type")
                        or pdef.get("enum")
                        or pdef.get("anyOf")
                        or pdef.get("oneOf")
                        or pdef.get("$ref")
                    ):
                        untyped.append(pname)
                    if not isinstance(pdef, dict) or len(str(pdef.get("description") or "").strip()) < 6:
                        undocumented.append(pname)

                if untyped:
                    issues += len(untyped)
                    penalty += min(25, 10 * len(untyped))
                    findings.append(
                        Finding(
                            severity="critical",
                            tool_name=name,
                            title=f"Untyped parameter(s): {', '.join(untyped)}",
                            detail=(
                                f"Parameter(s) {untyped} on '{name}' declare no JSON Schema 'type' or 'enum'—agents "
                                "will pass strings, ints, or nulls inconsistently."
                            ),
                            evidence={"tool": name, "untyped_params": untyped},
                            suggested_fix=f"Add explicit 'type', 'enum' (if constrained), and format examples for {untyped}.",
                        )
                    )
                if undocumented:
                    issues += len(undocumented)
                    penalty += min(18, 5 * len(undocumented))
                    findings.append(
                        Finding(
                            severity="warn",
                            tool_name=name,
                            title=f"Undocumented parameter(s): {', '.join(undocumented)}",
                            detail=(
                                f"Parameter(s) {undocumented} on '{name}' have no description—agents must guess "
                                "formats (like ID prefixes, date formats, or allowed codes)."
                            ),
                            evidence={"tool": name, "undocumented_params": undocumented},
                            suggested_fix=f"Add concise parameter descriptions with concrete examples for {undocumented}.",
                        )
                    )

        per_tool.append({"tool": name, "description_chars": len(desc), "issues": issues})

    # Original ToolProbe feature: Pairwise Tool-Confusion Matrix!
    collisions = detect_tool_collisions(tools)
    for col in collisions:
        penalty += 15
        findings.append(
            Finding(
                severity="warn",
                tool_name=f"{col.tool_a} ↔ {col.tool_b}",
                title=f"Tool-name/intent collision ({int(col.similarity * 100)}% overlap)",
                detail=col.reason,
                evidence=col.model_dump(),
                suggested_fix=(
                    f"Rename or disambiguate '{col.tool_a}' and '{col.tool_b}' explicitly "
                    "(e.g., 'Use A when you have an exact ID; use B only for name search')."
                ),
            )
        )

    elapsed = int((time.perf_counter() - t0) * 1000)
    if not tools:
        return (
            CheckResult(
                id="descriptions",
                name="2. Description Clarity & Tool Confusion",
                status=CheckStatus.WARN,
                score=40,
                summary="Server exposes 0 tools—nothing an agent can invoke.",
                duration_ms=elapsed,
                findings=findings,
                raw_proof={"tools_checked": 0},
            ),
            [],
        )

    score = max(0, 100 - penalty)
    has_critical = any(f.severity == "critical" for f in findings)
    if has_critical or score < 55:
        status = CheckStatus.FAIL
    elif findings:
        status = CheckStatus.WARN
    else:
        status = CheckStatus.PASS

    summary = (
        f"All {len(tools)} tool(s) have clear descriptions, typed parameters, and zero sibling collisions."
        if status == CheckStatus.PASS
        else (
            f"Found {len(findings)} clarity/schema issue(s) across {len(tools)} tool(s)"
            + (f", including {len(collisions)} colliding tool pair(s)." if collisions else ".")
        )
    )
    return (
        CheckResult(
            id="descriptions",
            name="2. Description Clarity & Tool Confusion",
            status=status,
            score=score,
            summary=summary,
            duration_ms=elapsed,
            findings=findings,
            raw_proof={
                "tools_checked": len(tools),
                "collisions_found": len(collisions),
                "collisions": [c.model_dump() for c in collisions],
                "per_tool": per_tool,
            },
        ),
        collisions,
    )


def analyze_schema_vs_behavior(probe_data: dict[str, Any], is_remote_third_party: bool) -> CheckResult:
    """Check 3: Schema vs. Runtime Behavior (crashes, hangs, ignored required fields)."""
    if is_remote_third_party:
        return CheckResult(
            id="behavior",
            name="3. Schema vs. Runtime Behavior",
            status=CheckStatus.SKIPPED,
            score=None,
            summary=(
                "Safely skipped active bad-input fuzzing on third-party remote URL (ethical read-only mode). "
                "Use Sandcovery sandbox mode with local/demo servers for runtime fuzzing."
            ),
            duration_ms=0,
            findings=[],
            raw_proof={"policy": "ethical_read_only_for_third_party_urls"},
        )

    edge_cases = probe_data.get("edge_case_results") or []
    resilience_ms = int(probe_data.get("resilience_ms") or 0)
    if not edge_cases:
        return CheckResult(
            id="behavior",
            name="3. Schema vs. Runtime Behavior",
            status=CheckStatus.SKIPPED,
            score=None,
            summary="No tools available for runtime fuzzing.",
            duration_ms=resilience_ms,
            findings=[],
            raw_proof={"cases_run": 0},
        )

    findings: list[Finding] = []
    crashes = 0
    hangs = 0
    ignored_required = 0

    for case in edge_cases:
        tname = case.get("tool_name", "<unknown>")
        cname = case.get("case", "bad_input")
        sent = case.get("sent_arguments")
        crashed = bool(case.get("server_crashed"))
        timed_out = bool(case.get("timed_out"))
        is_err = bool(case.get("is_error"))
        req_fields = case.get("required_fields") or []

        if crashed:
            crashes += 1
            findings.append(
                Finding(
                    severity="critical",
                    tool_name=tname,
                    title=f"Process crashed on '{cname}' input",
                    detail=f"Sending {json.dumps(sent)} to '{tname}' killed the MCP server process inside the sandbox.",
                    evidence={"failing_input": {"tool": tname, "arguments": sent}, "stderr": str(case.get("stderr") or "")[:400]},
                    suggested_fix="Validate 'arguments' is a dict and catch invalid parameter types with JSON-RPC error -32602.",
                )
            )
        elif timed_out:
            hangs += 1
            findings.append(
                Finding(
                    severity="warn",
                    tool_name=tname,
                    title=f"Server hung without replying on '{cname}'",
                    detail=f"Tool '{tname}' timed out when sent {json.dumps(sent)}, stalling calling agents.",
                    evidence={"failing_input": {"tool": tname, "arguments": sent}},
                    suggested_fix="Always return a fast validation error response instead of hanging.",
                )
            )
        elif cname == "empty_arguments" and req_fields and not is_err:
            ignored_required += 1
            findings.append(
                Finding(
                    severity="warn",
                    tool_name=tname,
                    title="Silently ignored missing required fields",
                    detail=f"Tool '{tname}' declares required={req_fields}, yet returned success when called with empty {{}}.",
                    evidence={"tool": tname, "required": req_fields, "response": str(case.get("response_text") or "")[:240]},
                    suggested_fix="Enforce declared 'required' fields at runtime and return an explicit error when missing.",
                )
            )

    score = max(0, 100 - (crashes * 28) - (hangs * 18) - (ignored_required * 15))
    if crashes > 0:
        status = CheckStatus.FAIL
        summary = f"Server crashed on {crashes}/{len(edge_cases)} bad-input probe(s) inside the sandbox."
    elif hangs > 0 or ignored_required > 0:
        status = CheckStatus.WARN
        summary = f"Survived {len(edge_cases)} probe(s) without crashing, but had {hangs} hang(s) and {ignored_required} ignored-required mismatch(es)."
    else:
        status = CheckStatus.PASS
        summary = f"All {len(edge_cases)} runtime bad-input probe(s) matched schema rules without crashing or hanging."

    return CheckResult(
        id="behavior",
        name="3. Schema vs. Runtime Behavior",
        status=status,
        score=score,
        summary=summary,
        duration_ms=resilience_ms,
        findings=findings,
        raw_proof={"cases_run": len(edge_cases), "crashes": crashes, "hangs": hangs, "cases": edge_cases[:12]},
    )


def analyze_error_recoverability(probe_data: dict[str, Any], is_remote_third_party: bool) -> CheckResult:
    """Check 4: Error Recoverability — when a call fails, does the error tell an AI agent HOW to fix it?"""
    if is_remote_third_party:
        return CheckResult(
            id="recoverability",
            name="4. Error Recoverability",
            status=CheckStatus.SKIPPED,
            score=None,
            summary="Skipped in read-only remote mode (requires sandboxed bad-input error responses).",
            duration_ms=0,
            findings=[],
            raw_proof={"policy": "requires_sandbox_error_probes"},
        )

    edge_cases = probe_data.get("edge_case_results") or []
    error_replies = [
        c for c in edge_cases
        if isinstance(c, dict) and not c.get("server_crashed") and not c.get("timed_out") and c.get("is_error")
    ]
    if not error_replies:
        crashes = sum(1 for c in edge_cases if c.get("server_crashed"))
        if crashes > 0:
            return CheckResult(
                id="recoverability",
                name="4. Error Recoverability",
                status=CheckStatus.FAIL,
                score=0,
                summary="Server crashed instead of returning recoverable error messages.",
                duration_ms=0,
                findings=[
                    Finding(
                        severity="critical",
                        title="Zero recoverable errors returned",
                        detail="Bad inputs terminated the process before any error message could guide the agent.",
                        suggested_fix="Return structured JSON-RPC -32602 errors naming the bad parameter and expected format.",
                    )
                ],
                raw_proof={"error_replies_evaluated": 0, "crashes": crashes},
            )
        return CheckResult(
            id="recoverability",
            name="4. Error Recoverability",
            status=CheckStatus.SKIPPED,
            score=None,
            summary="No error replies captured to evaluate recoverability.",
            duration_ms=0,
            findings=[],
            raw_proof={"error_replies_evaluated": 0},
        )

    findings: list[Finding] = []
    actionable_count = 0
    cryptic_count = 0
    traceback_count = 0
    evaluated_samples: list[dict[str, Any]] = []

    for c in error_replies:
        tname = c.get("tool_name", "<unknown>")
        msg = str(c.get("response_text") or "").strip()
        has_trace = any(re.search(p, msg) for p in STACK_TRACE_PATTERNS)
        is_cryptic = any(re.search(p, msg, re.IGNORECASE) for p in CRYPTIC_ERROR_PATTERNS) or len(msg) < 18
        has_guidance = any(re.search(p, msg, re.IGNORECASE) for p in ACTIONABLE_HINTS)

        if has_trace:
            traceback_count += 1
            verdict_tag = "traceback_leak"
            if traceback_count <= 3:
                findings.append(
                    Finding(
                        severity="critical",
                        tool_name=tname,
                        title="Unrecoverable raw stack trace returned as error",
                        detail=f"On '{c.get('case')}', '{tname}' dumped an internal traceback instead of telling the agent how to fix its parameters.",
                        evidence={"case": c.get("case"), "error_excerpt": msg[:360]},
                        suggested_fix="Replace raw tracebacks with concise messages like: \"Invalid 'order_id': expected 'ORD-XXXX' format.\"",
                    )
                )
        elif is_cryptic or not has_guidance:
            cryptic_count += 1
            verdict_tag = "unactionable"
            if cryptic_count <= 4:
                findings.append(
                    Finding(
                        severity="warn",
                        tool_name=tname,
                        title=f"Cryptic / unactionable error: {msg[:60]!r}",
                        detail=(
                            f"On '{c.get('case')}', '{tname}' returned {msg[:100]!r} without naming the invalid parameter "
                            "or expected format—agents will retry blindly or give up."
                        ),
                        evidence={"case": c.get("case"), "sent": c.get("sent_arguments"), "error_message": msg[:260]},
                        suggested_fix="Include (1) offending parameter name, (2) expected type/format, and (3) a valid example in every error.",
                    )
                )
        else:
            actionable_count += 1
            verdict_tag = "actionable"

        evaluated_samples.append({"tool": tname, "case": c.get("case"), "grade": verdict_tag, "message": msg[:200]})

    total = len(error_replies)
    ratio = actionable_count / total
    score = int(round(ratio * 100))
    if traceback_count > 0:
        score = max(0, score - 25)

    if traceback_count > 0 or score < 40:
        status = CheckStatus.FAIL
    elif score < 85:
        status = CheckStatus.WARN
    else:
        status = CheckStatus.PASS

    summary = (
        f"{actionable_count}/{total} error response(s) gave actionable recovery guidance"
        + (f" ({cryptic_count} cryptic, {traceback_count} raw stack trace(s))." if (cryptic_count or traceback_count) else " — agents can self-correct reliably.")
    )
    return CheckResult(
        id="recoverability",
        name="4. Error Recoverability",
        status=status,
        score=score,
        summary=summary,
        duration_ms=0,
        findings=findings,
        raw_proof={"total_errors": total, "actionable": actionable_count, "cryptic": cryptic_count, "tracebacks": traceback_count, "samples": evaluated_samples[:10]},
    )


def analyze_bloat(
    tools: list[dict[str, Any]],
    tool_outputs: list[dict[str, Any]],
    handshake_ok: bool = True,
) -> CheckResult:
    """Check 5: Manifest & Runtime Response Bloat (context window token burn)."""
    if not handshake_ok:
        return CheckResult(
            id="bloat",
            name="5. Manifest & Response Bloat",
            status=CheckStatus.SKIPPED,
            score=None,
            summary="Skipped — server did not return tools/list.",
            duration_ms=0,
            findings=[],
            raw_proof={"skipped_reason": "handshake_incomplete"},
        )

    findings: list[Finding] = []
    manifest_chars = sum(len(json.dumps(t, ensure_ascii=False)) for t in tools if isinstance(t, dict))
    manifest_tokens = max(1, manifest_chars // 4) if tools else 0
    penalty = 0

    for t in tools:
        if not isinstance(t, dict):
            continue
        tname = str(t.get("name") or "<unnamed>")
        dlen = len(str(t.get("description") or ""))
        if dlen > 1500:
            penalty += 15
            findings.append(
                Finding(
                    severity="warn",
                    tool_name=tname,
                    title=f"Bloated tool description ({dlen:,} chars)",
                    detail=f"Tool '{tname}' description consumes ~{dlen // 4:,} tokens on every agent turn.",
                    evidence={"tool": tname, "description_chars": dlen},
                    suggested_fix="Trim description under ~400 chars—keep rules concise and move long docs out of the tool manifest.",
                )
            )

    if manifest_tokens > 3500:
        penalty += 25
        findings.append(
            Finding(
                severity="warn",
                title=f"Heavy manifest context footprint (~{manifest_tokens:,} tokens/turn)",
                detail=(
                    f"Loading this server's {len(tools)} tool schema(s) burns ~{manifest_tokens:,} prompt tokens "
                    "on EVERY single turn before the user even asks a question."
                ),
                evidence={"manifest_tokens": manifest_tokens, "manifest_chars": manifest_chars},
                suggested_fix="Split unrelated tools into separate scoped MCP servers and shorten verbose descriptions.",
            )
        )

    # Runtime response bloat from sandboxed calls
    max_resp_chars = 0
    bloated_responses = 0
    for out in tool_outputs:
        if not isinstance(out, dict) or out.get("is_error"):
            continue
        rchars = int(out.get("response_chars") or len(str(out.get("response_text") or "")))
        max_resp_chars = max(max_resp_chars, rchars)
        if rchars > 1800:
            bloated_responses += 1
            penalty += 22
            findings.append(
                Finding(
                    severity="warn",
                    tool_name=out.get("tool_name"),
                    title=f"Bloated runtime response ({rchars:,} chars / ~{rchars // 4:,} tokens)",
                    detail=(
                        f"A single call to '{out.get('tool_name')}' returned {rchars:,} chars, flooding the agent's "
                        "context window with noise and degrading reasoning accuracy."
                    ),
                    evidence={"tool": out.get("tool_name"), "response_chars": rchars, "preview": str(out.get("response_text") or "")[:300]},
                    suggested_fix="Strip internal debug/audit blobs and return only compact, task-relevant JSON fields (or paginate).",
                )
            )

    score = max(0, 100 - penalty)
    status = CheckStatus.PASS if not findings else (CheckStatus.FAIL if score < 45 else CheckStatus.WARN)
    summary = (
        f"Lean manifest (~{manifest_tokens:,} tokens)"
        + (f" and compact runtime responses (max {max_resp_chars:,} chars)." if max_resp_chars else ".")
        if status == CheckStatus.PASS
        else (
            f"Context bloat detected: manifest ~{manifest_tokens:,} tokens"
            + (f", max tool response {max_resp_chars:,} chars (~{max_resp_chars // 4:,} tokens)." if max_resp_chars else ".")
        )
    )
    return CheckResult(
        id="bloat",
        name="5. Manifest & Response Bloat",
        status=status,
        score=score,
        summary=summary,
        duration_ms=0,
        findings=findings,
        raw_proof={
            "manifest_chars": manifest_chars,
            "manifest_tokens": manifest_tokens,
            "max_response_chars": max_resp_chars,
            "bloated_responses": bloated_responses,
        },
    )


def compute_readiness_verdict(
    checks: list[CheckResult],
    tool_names: list[str],
) -> tuple[Verdict, int, str, dict[str, Any]]:
    """Compute transparent deterministic Readiness Score (0..100) and READY / NEEDS_FIXES / NOT_READY verdict."""
    weights = {
        "handshake": 0.20,
        "descriptions": 0.25,
        "behavior": 0.20,
        "recoverability": 0.20,
        "bloat": 0.15,
    }
    by_id = {c.id: c for c in checks}
    handshake = by_id.get("handshake")
    auth_required = bool(
        handshake and isinstance(handshake.raw_proof, dict) and handshake.raw_proof.get("auth_required")
    )

    weighted_sum = 0.0
    total_w = 0.0
    for cid, w in weights.items():
        chk = by_id.get(cid)
        if chk and chk.score is not None and chk.status != CheckStatus.SKIPPED:
            weighted_sum += chk.score * w
            total_w += w
    readiness_score = int(round(weighted_sum / total_w)) if total_w > 0 else 0

    failing_tools: set[str] = set()
    warned_tools: set[str] = set()
    for chk in checks:
        for f in chk.findings:
            if f.tool_name and "↔" not in f.tool_name:
                if f.severity == "critical":
                    failing_tools.add(f.tool_name)
                elif f.severity == "warn":
                    warned_tools.add(f.tool_name)

    if handshake and handshake.status == CheckStatus.FAIL:
        verdict = Verdict.NOT_READY
        readiness_score = 0
        reason = "Server failed MCP handshake—agents cannot connect or discover tools."
    elif auth_required:
        verdict = Verdict.NEEDS_FIXES
        reason = "Server requires authentication (HTTP 401/403). Provide credentials to inspect tool usability."
    elif any(c.status == CheckStatus.FAIL for c in checks) or readiness_score < 60:
        verdict = Verdict.NOT_READY
        failed_names = [c.name.split(". ", 1)[-1] for c in checks if c.status == CheckStatus.FAIL]
        reason = (
            f"Agent readiness score {readiness_score}/100 — high risk of agent task failure in: "
            + (", ".join(failed_names) if failed_names else "multiple checks") + "."
        )
    elif any(c.status == CheckStatus.WARN for c in checks) or readiness_score < 85:
        verdict = Verdict.NEEDS_FIXES
        warn_names = [c.name.split(". ", 1)[-1] for c in checks if c.status == CheckStatus.WARN]
        reason = f"Agent readiness score {readiness_score}/100 — usable, but agents will lose accuracy/tokens due to: {', '.join(warn_names)}."
    else:
        verdict = Verdict.READY
        reason = f"Agent readiness score {readiness_score}/100 — clear schemas, recoverable errors, and lean responses."

    gate_decision = {
        "verdict": verdict.value,
        "readiness_score": readiness_score,
        "agent_ready": verdict == Verdict.READY,
        "auth_required": auth_required,
        "failing_tools": sorted(failing_tools),
        "warned_tools": sorted(warned_tools - failing_tools),
        "ready_tools": [t for t in tool_names if t not in failing_tools and t not in warned_tools],
    }
    return verdict, readiness_score, reason, gate_decision


def build_readme_badge(verdict: Verdict, readiness_score: int) -> str:
    color = {"READY": "brightgreen", "NEEDS_FIXES": "yellow", "NOT_READY": "red"}[verdict.value]
    label = verdict.value.replace("_", "%20")
    return f"![ToolProbe Agent Readiness](https://img.shields.io/badge/ToolProbe-{label}%20({readiness_score}%2F100)-{color})"


def _extract_json_object(raw_text: str) -> Optional[dict[str, Any]]:
    text = raw_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.IGNORECASE).strip()
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        m = re.search(r"\{.*\}", text, re.DOTALL)
        if m:
            try:
                parsed = json.loads(m.group(0))
                return parsed if isinstance(parsed, dict) else None
            except Exception:
                return None
        return None


def generate_summary_and_manifest_patch(
    target: str,
    verdict: Verdict,
    readiness_score: int,
    checks: list[CheckResult],
    tools: list[dict[str, Any]],
) -> tuple[str, list[str], Optional[list[dict[str, Any]]]]:
    """Generate plain-English diagnosis, concrete fixes, and a ready-to-paste rewritten tools manifest via Gemini."""
    deterministic_fixes: list[str] = []
    for chk in checks:
        for f in chk.findings:
            if f.suggested_fix and f.suggested_fix not in deterministic_fixes:
                deterministic_fixes.append(f.suggested_fix)

    fallback_summary = (
        f"ToolProbe rated '{target}' {verdict.value} ({readiness_score}/100). "
        + " ".join(c.summary for c in checks if c.status != CheckStatus.SKIPPED)
    )

    if not GEMINI_API_KEY:
        return fallback_summary, deterministic_fixes[:5], None

    needs_patch = verdict != Verdict.READY and bool(tools)
    compact_checks = [
        {
            "check": c.name,
            "status": c.status.value,
            "score": c.score,
            "summary": c.summary,
            "findings": [
                {"severity": f.severity, "tool": f.tool_name, "title": f.title, "detail": f.detail}
                for f in c.findings[:5]
            ],
        }
        for c in checks
    ]

    try:
        client = genai.Client(api_key=GEMINI_API_KEY)
        patch_instruction = (
            'Also include "fixed_tools": a rewritten list (up to 4 tools) of the weak MCP tool definitions '
            "with disambiguated descriptions (under 300 chars each), strict JSON Schema types, enums, and concrete format examples."
            if needs_patch
            else 'Set "fixed_tools": null.'
        )
        prompt = (
            f"You are an MCP Agent-Ergonomics engineer auditing '{target}' "
            f"(Verdict: {verdict.value}, Readiness Score: {readiness_score}/100).\n"
            f"Checks:\n{json.dumps(compact_checks, ensure_ascii=False)[:4500]}\n\n"
            + (f"Current tools (first 4):\n{json.dumps(tools[:4], ensure_ascii=False)[:3500]}\n\n" if needs_patch else "")
            + f"Return STRICT JSON:\n"
            '{"summary": "2 crisp plain-English sentences explaining whether an AI agent will succeed or fail with this server and why", '
            '"fixes": ["up to 4 concrete developer fixes (empty if READY)"], '
            '"fixed_tools": [...] or null}\n'
            + patch_instruction
        )
        resp = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.1,
            ),
        )
        parsed = _extract_json_object(resp.text or "") or {}
        summary = str(parsed.get("summary") or fallback_summary).strip()
        fixes = [str(x).strip() for x in (parsed.get("fixes") or []) if str(x).strip()]
        raw_patch = parsed.get("fixed_tools")
        patch = raw_patch if isinstance(raw_patch, list) and all(isinstance(x, dict) for x in raw_patch) else None
        return summary, (fixes or deterministic_fixes[:4]), patch
    except Exception:
        return fallback_summary, deterministic_fixes[:4], None
