"""Self-contained stdio MCP probe harness.

Executed INSIDE an isolated Sandcovery ephemeral sandbox (or isolated subprocess).
Requires only Python 3 standard library—zero third-party installs inside the sandbox!
Captures handshake latency, per-tool runtime latency, response byte/token sizes,
bad-input behavior (crashes, hangs, silent accepts, stack traces), and exact error payloads
for Error Recoverability scoring.
"""
from __future__ import annotations

HARNESS_SCRIPT = r'''#!/usr/bin/env python3
import base64
import json
import os
import select
import shlex
import subprocess
import sys
import tempfile
import time

START_MARKER = "===TOOLPROBE_RESULT_START==="
END_MARKER = "===TOOLPROBE_RESULT_END==="


def read_json_line(proc, timeout=8.0):
    """Read one JSON-RPC line from proc.stdout with a timeout (works on Linux & Windows)."""
    deadline = time.monotonic() + timeout
    if os.name != "nt":
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            ready, _, _ = select.select([proc.stdout], [], [], remaining)
            if ready:
                line = proc.stdout.readline()
                if not line:
                    return None
                line = line.strip()
                if not line:
                    continue
                try:
                    return json.loads(line)
                except Exception:
                    continue
            if proc.poll() is not None:
                return None
        return None
    else:
        import queue, threading
        q = queue.Queue()
        def _reader():
            while True:
                line = proc.stdout.readline()
                if not line:
                    q.put(None)
                    return
                s = line.strip()
                if not s:
                    continue
                try:
                    q.put(json.loads(s))
                    return
                except Exception:
                    continue
        t = threading.Thread(target=_reader, daemon=True)
        t.start()
        try:
            return q.get(timeout=timeout)
        except queue.Empty:
            return None


def start_server(cmd_list):
    return subprocess.Popen(
        cmd_list,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )


def send_rpc(proc, payload, timeout=8.0):
    if proc.poll() is not None:
        return None, True, 0
    t0 = time.perf_counter()
    try:
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()
    except Exception:
        return None, True, int((time.perf_counter() - t0) * 1000)
    if "id" not in payload:
        return None, False, int((time.perf_counter() - t0) * 1000)
    deadline = time.monotonic() + timeout
    resp = None
    while time.monotonic() < deadline:
        msg = read_json_line(proc, timeout=max(0.05, deadline - time.monotonic()))
        if msg is None:
            break
        if isinstance(msg, dict) and msg.get("id") == payload["id"]:
            resp = msg
            break
    crashed = proc.poll() is not None and resp is None
    return resp, crashed, int((time.perf_counter() - t0) * 1000)


def stop_server(proc):
    stderr_text = ""
    try:
        if proc.stdin:
            proc.stdin.close()
    except Exception:
        pass
    try:
        proc.terminate()
        proc.wait(timeout=2)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        if proc.stderr:
            stderr_text = proc.stderr.read() or ""
    except Exception:
        pass
    return stderr_text[:1500]


def run_handshake(cmd_list):
    t0 = time.perf_counter()
    proc = start_server(cmd_list)
    protocol_errors = []
    init_resp = None
    tools_resp = None
    try:
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "ToolProbe", "version": "2.0.0"},
            },
        }
        init_resp, crashed, _ = send_rpc(proc, init_req, timeout=12.0)
        if crashed or init_resp is None:
            protocol_errors.append("Server failed to reply to MCP initialize request.")
            return proc, init_resp, tools_resp, int((time.perf_counter() - t0) * 1000), protocol_errors

        send_rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"}, timeout=1.0)

        tools_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        tools_resp, crashed, _ = send_rpc(proc, tools_req, timeout=10.0)
        if crashed or tools_resp is None:
            protocol_errors.append("Server failed to reply to MCP tools/list request.")
    except Exception as exc:
        protocol_errors.append(f"Handshake exception: {type(exc).__name__}: {exc}")

    ms = int((time.perf_counter() - t0) * 1000)
    return proc, init_resp, tools_resp, ms, protocol_errors


def build_minimal_sample_args(tool):
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    sample = {}
    keys = list(required) if required else list(props.keys())[:2]
    for key in keys:
        pdef = props.get(key) if isinstance(props, dict) else {}
        ptype = (pdef or {}).get("type") if isinstance(pdef, dict) else "string"
        if ptype in ("number", "integer"):
            sample[key] = 1042
        elif ptype == "boolean":
            sample[key] = True
        elif ptype == "array":
            sample[key] = ["sample"]
        elif ptype == "object":
            sample[key] = {}
        else:
            enum_vals = (pdef or {}).get("enum") if isinstance(pdef, dict) else None
            if isinstance(enum_vals, list) and enum_vals:
                sample[key] = enum_vals[0]
            elif "order" in key.lower() or key.lower() in ("ref", "id"):
                sample[key] = "ORD-1042"
            elif "customer" in key.lower() or "name" in key.lower():
                sample[key] = "Alice Chen"
            else:
                sample[key] = "test"
    return sample


def extract_response_text(resp):
    if not isinstance(resp, dict):
        return ""
    if "error" in resp and isinstance(resp["error"], dict):
        return str(resp["error"].get("message") or json.dumps(resp["error"]))
    res = resp.get("result")
    if isinstance(res, dict):
        content = res.get("content")
        if isinstance(content, list):
            parts = [str(c.get("text", "")) for c in content if isinstance(c, dict) and c.get("text")]
            if parts:
                return "\n".join(parts)
    return json.dumps(resp, ensure_ascii=False)


def is_error_response(resp):
    if not isinstance(resp, dict):
        return False
    if "error" in resp:
        return True
    res = resp.get("result")
    return isinstance(res, dict) and bool(res.get("isError"))


def main():
    job = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
    temp_file = None
    if job.get("script_source"):
        fd, temp_file = tempfile.mkstemp(prefix="toolprobe_target_", suffix=".py")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(job["script_source"])
        cmd_list = [sys.executable, temp_file]
    else:
        cmd_list = shlex.split(job["command"])

    proc, init_resp, tools_resp, handshake_ms, protocol_errors = run_handshake(cmd_list)
    tools = ((tools_resp or {}).get("result") or {}).get("tools") or []
    edge_case_results = []
    tool_outputs = []
    t_res = time.perf_counter()

    # Optional replay mode: execute a specific list of tool calls inside the sandbox (for benchmark runner!)
    if job.get("replay_calls") is not None:
        replayed = []
        if not protocol_errors:
            req_id = 50
            for call in job["replay_calls"]:
                req_id += 1
                resp, crashed, lat_ms = send_rpc(
                    proc,
                    {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": call["name"], "arguments": call.get("arguments")}},
                    timeout=8.0,
                )
                stderr = ""
                if crashed:
                    stderr = stop_server(proc)
                    proc, _, _, _, _ = run_handshake(cmd_list)
                txt = extract_response_text(resp) if resp is not None else (stderr or "Server crashed")
                replayed.append({
                    "name": call["name"],
                    "arguments": call.get("arguments"),
                    "is_error": crashed or is_error_response(resp),
                    "crashed": crashed,
                    "latency_ms": lat_ms,
                    "response_chars": len(txt),
                    "response_text": txt[:6000],
                })
        stop_server(proc)
        if temp_file and os.path.exists(temp_file):
            try:
                os.remove(temp_file)
            except Exception:
                pass
        print(START_MARKER)
        print(json.dumps({"initialize_response": init_resp, "tools_list_response": tools_resp, "protocol_errors": protocol_errors, "replayed": replayed}, ensure_ascii=False))
        print(END_MARKER)
        return

    if not protocol_errors and isinstance(tools, list):
        req_id = 10
        for tool in tools[:4]:
            if not isinstance(tool, dict):
                continue
            tname = tool.get("name")
            if not tname:
                continue

            # 1) Minimal sample call to measure real runtime latency & response payload size
            sample_args = build_minimal_sample_args(tool)
            req_id += 1
            resp, crashed, call_ms = send_rpc(
                proc,
                {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tname, "arguments": sample_args}},
                timeout=6.0,
            )
            if crashed:
                stderr = stop_server(proc)
                edge_case_results.append({
                    "tool_name": tname,
                    "case": "sample_valid_call",
                    "sent_arguments": sample_args,
                    "server_crashed": True,
                    "timed_out": False,
                    "is_error": True,
                    "latency_ms": call_ms,
                    "response_chars": 0,
                    "response_text": "",
                    "stderr": stderr,
                })
                proc, _, _, _, _ = run_handshake(cmd_list)
            elif isinstance(resp, dict):
                txt = extract_response_text(resp)
                tool_outputs.append({
                    "tool_name": tname,
                    "sent_arguments": sample_args,
                    "is_error": is_error_response(resp),
                    "latency_ms": call_ms,
                    "response_chars": len(txt),
                    "response_text": txt[:2000],
                })

            # 2) Schema-vs-behavior & error-recoverability probes
            bad_cases = [
                ("empty_arguments", {}),
                ("wrong_param_types", {"__toolprobe_invalid__": 99999}),
                ("null_arguments", None),
            ]
            # Also send wrong type for the first required/declared property if present
            schema = tool.get("inputSchema") or {}
            props = schema.get("properties") or {}
            req_fields = schema.get("required") or []
            if isinstance(props, dict) and props:
                first_key = req_fields[0] if req_fields else next(iter(props.keys()))
                pdef = props.get(first_key) if isinstance(props.get(first_key), dict) else {}
                bad_val = "not_an_integer" if pdef.get("type") in ("integer", "number") else 999999
                bad_cases.append(("type_mismatch", {first_key: bad_val}))

            for case_name, bad_args in bad_cases:
                req_id += 1
                resp, crashed, call_ms = send_rpc(
                    proc,
                    {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tname, "arguments": bad_args}},
                    timeout=6.0,
                )
                stderr = ""
                timed_out = resp is None and not crashed
                if crashed or timed_out:
                    stderr = stop_server(proc)
                    proc, _, _, _, _ = run_handshake(cmd_list)
                txt = extract_response_text(resp) if resp is not None else ""
                edge_case_results.append({
                    "tool_name": tname,
                    "case": case_name,
                    "sent_arguments": bad_args,
                    "required_fields": req_fields,
                    "server_crashed": crashed,
                    "timed_out": timed_out,
                    "is_error": is_error_response(resp),
                    "latency_ms": call_ms,
                    "response_chars": len(txt),
                    "response_text": txt[:1500],
                    "stderr": stderr,
                })

    resilience_ms = int((time.perf_counter() - t_res) * 1000)
    final_stderr = stop_server(proc)
    if temp_file and os.path.exists(temp_file):
        try:
            os.remove(temp_file)
        except Exception:
            pass

    result = {
        "initialize_response": init_resp,
        "tools_list_response": tools_resp,
        "handshake_ms": handshake_ms,
        "resilience_ms": resilience_ms,
        "protocol_errors": protocol_errors,
        "edge_case_results": edge_case_results,
        "tool_outputs": tool_outputs,
        "stderr": final_stderr,
    }
    print(START_MARKER)
    print(json.dumps(result, ensure_ascii=False))
    print(END_MARKER)


if __name__ == "__main__":
    main()
'''
