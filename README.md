# ToolProbe — Will an AI Agent Actually Succeed With Your MCP Server?

> **Agent Stack 48 — Track 02: Tools & Toolkits for AI Agents**  
> Built by **Team DIMENSIONS** · MIT License

Most MCP testers ask *"is this server malicious?"* **ToolProbe asks the question every MCP developer hits daily: *"will an AI agent actually succeed when calling this server — or will vague descriptions, colliding tool names, cryptic errors, and bloated responses make it fail?"***

ToolProbe is itself an **MCP server** (plus an interactive 1-page web app) that audits any MCP server across **5 deterministic Agent-Usability checks** inside isolated **Sandcovery** ephemeral sandboxes, discovers live MCP servers via **Wellknown**, generates drop-in rewritten tool schemas with **Gemini**, and **proves the fixes live with a 5-task Before → After LLM benchmark**.

---

## Live Proof: Before vs. After Benchmark
We run the **exact same Gemini agent** on **5 real e-commerce support tasks** (deterministic ground-truth grading, up to 3 turns with error self-recovery) against two MCP servers sharing the **exact same order database**:

* **BEFORE (`messy-shop-mcp`):** Realistic dev mistakes — colliding tools (`get_order` ↔ `fetch_orders`), untyped params, undocumented `ORD-` prefixes, cryptic `Error 500` / stack traces, and ~4.5 KB of debug bloat per reply.
* **AFTER (`fixed-shop-mcp`):** Exact same backend after applying ToolProbe's rewrites — disambiguated tool roles, typed schemas with format examples, self-healing error messages, and compact responses.

Click **"Run Live 5-Task Benchmark"** on the live demo (or call `run_before_after_benchmark` over MCP) to watch the real multi-turn tool calls, self-recovery rate, task pass jump, and ~90% response-token reduction live.

---

## The 5 Agent-Usability Checks (Reason → Connect → Act → Prove)

| # | Check | What It Catches |
|---|---|---|
| **1** | **Handshake & Latency** | Broken JSON-RPC 2.0, slow discovery handshakes, slow runtime tool calls, and HTTP 401/403 auth walls (cleanly skips uninspected checks rather than false-passing). |
| **2** | **Description Clarity & Tool-Confusion Matrix** | Missing/vague descriptions, untyped or undocumented params, `required` mismatches, and **pairwise colliding sibling tools** (e.g., `get_order` ↔ `fetch_orders` without disambiguation). |
| **3** | **Schema vs. Runtime Behavior** *(Sandcovery Box)* | Process crashes, hangs/timeouts, and silently ignored `required` fields when fed malformed/null/type-mismatched inputs inside a disposable sandbox. |
| **4** | **Error Recoverability** *(Sandcovery Box)* | Grades whether failing calls tell an AI agent *which parameter* failed and *how to fix it* vs. dead-end `"Error 500"`, `"400 Bad Request"`, or raw stack traces. |
| **5** | **Manifest & Response Bloat** | Flags heavy tool manifests (e.g., real live Wellknown servers burning 7,400–8,033 tokens/turn!) and bloated runtime payloads that drown agent reasoning. |

Plus:
* **Drop-In Auto-Rewrite Manifest Patch:** Gemini rewrites weak tool schemas into clean, disambiguated, strictly typed JSON you can copy straight into your server.
* **README Readiness Badge:** One-click Shields.io Markdown badge (`READY / NEEDS_FIXES / NOT_READY` + score).
* **Ethical by Design:** Remote third-party URLs discovered from Wellknown are strictly audited in **Safe Read-Only Mode** (SSRF-guarded, 1 MiB response-capped, zero unauthorized fuzzing).

---

## Plug ToolProbe Into Any AI Agent (MCP Server)

### Remote Streamable HTTP (`/mcp`)
```json
{
  "mcpServers": {
    "toolprobe": {
      "url": "https://<your-deployed-url>/mcp"
    }
  }
}
```
Discovery endpoints: `GET /.well-known/mcp.json` and `GET /.well-known/agent-card.json`.

### Local Stdio
```bash
python -m app.mcp_server
```

### Exposed MCP Tools
* `audit_mcp_usability(target_type, target, use_sandcovery=true, wellknown_id?)`
* `run_before_after_benchmark(use_sandcovery=true)`
* `search_wellknown_mcp(query, limit=6)`
* `list_demo_targets()`

---

## Quickstart (100% Free Tier)

```bash
git clone https://github.com/daarcbro/toolprobe.git
cd toolprobe
python -m venv .venv
.\.venv\Scripts\activate      # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # add free GEMINI_API_KEY + SANDCOVERY_API_KEY
uvicorn app.main:app --reload --port 8000
```

Run tests:
```bash
python tests/test_toolprobe.py
```

## Tech Stack
Python 3.12 · FastAPI · Uvicorn · [Sandcovery](https://www.sandcovery.com/) Ephemeral Sandboxes · [Wellknown](https://wellknown.network/) Live MCP Index · Google Gemini (`gemini-3.5-flash-lite`) · Tailwind CSS

## License
MIT — see [LICENSE](./LICENSE).
