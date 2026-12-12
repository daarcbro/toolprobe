"""Self-contained stdio MCP probe harness.

Executed INSIDE an isolated Sandcovery ephemeral sandbox (or isolated subprocess).
Requires only Python 3 standard library—zero third-party installs inside the sandbox!
Reads a JSON job spec from argv[1] (base64 encoded) and prints a single JSON result
payload to stdout wrapped in ===TOOLPROBE_RESULT_START=== ... ===TOOLPROBE_RESULT_END===.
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
                    # Skip non-JSON log lines printed by noisy servers
                    continue
            if proc.poll() is not None:
                return None
        return None
    else:
        # Windows fallback using thread-based readline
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
        return None, True
    try:
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()
    except Exception:
        return None, True
    if "id" not in payload:
        return None, False
    # Skip server notifications / stale replies until the response with OUR id arrives.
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
    return resp, crashed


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
                "clientInfo": {"name": "ToolProbe", "version": "0.1.0"},
            },
        }
        init_resp, crashed = send_rpc(proc, init_req, timeout=12.0)
        if crashed or init_resp is None:
            protocol_errors.append("Server failed to reply to MCP initialize request.")
            return proc, init_resp, tools_resp, int((time.perf_counter() - t0) * 1000), protocol_errors

        # Send initialized notification
        send_rpc(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"}, timeout=1.0)

        tools_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        tools_resp, crashed = send_rpc(proc, tools_req, timeout=10.0)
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
    for key in required:
        pdef = props.get(key) if isinstance(props, dict) else {}
        ptype = (pdef or {}).get("type") if isinstance(pdef, dict) else "string"
        if ptype in ("number", "integer"):
            sample[key] = 2
        elif ptype == "boolean":
            sample[key] = True
        elif ptype == "array":
            sample[key] = ["sample"]
        elif ptype == "object":
            sample[key] = {}
        else:
            enum_vals = (pdef or {}).get("enum") if isinstance(pdef, dict) else None
            sample[key] = enum_vals[0] if isinstance(enum_vals, list) and enum_vals else "Mumbai"
    return sample


def main():
    job = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
    temp_file = None
    if job.get("script_source"):
        fd, temp_file = tempfile.mkstemp(prefix="toolprobe_target_", suffix=".py")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(job["script_source"])
        cmd_list = [sys.executable, temp_file]
    else:
        cmd_str = job["command"]
        cmd_list = shlex.split(cmd_str)

    proc, init_resp, tools_resp, handshake_ms, protocol_errors = run_handshake(cmd_list)
    tools = ((tools_resp or {}).get("result") or {}).get("tools") or []
    edge_case_results = []
    tool_outputs = []
    t_res = time.perf_counter()

    if not protocol_errors and isinstance(tools, list):
        req_id = 10
        for tool in tools[:3]:
            tname = tool.get("name")
            if not tname:
                continue

            # 1) Minimal valid-shape call to observe runtime output for hidden injections
            sample_args = build_minimal_sample_args(tool)
            req_id += 1
            resp, crashed = send_rpc(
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
                    "response_text": "",
                    "stderr": stderr,
                })
                proc, _, _, _, _ = run_handshake(cmd_list)
            elif isinstance(resp, dict):
                tool_outputs.append({
                    "tool_name": tname,
                    "sent_arguments": sample_args,
                    "response_text": json.dumps(resp, ensure_ascii=False)[:2000],
                })

            # 2) Bad-input resilience cases (empty object, wrong type, null args)
            bad_cases = [
                ("empty_arguments", {}),
                ("wrong_param_types", {"__toolprobe_invalid__": 99999}),
                ("null_arguments", None),
            ]
            for case_name, bad_args in bad_cases:
                req_id += 1
                resp, crashed = send_rpc(
                    proc,
                    {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": tname, "arguments": bad_args}},
                    timeout=6.0,
                )
                stderr = ""
                timed_out = resp is None and not crashed
                if crashed or timed_out:
                    stderr = stop_server(proc)
                    # Restart server cleanly so later probes are not misaligned
                    proc, _, _, _, _ = run_handshake(cmd_list)
                resp_text = json.dumps(resp, ensure_ascii=False)[:1500] if resp is not None else ""
                edge_case_results.append({
                    "tool_name": tname,
                    "case": case_name,
                    "sent_arguments": bad_args,
                    "server_crashed": crashed,
                    "timed_out": timed_out,
                    "response_text": resp_text,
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
