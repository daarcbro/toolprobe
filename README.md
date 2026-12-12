# ToolProbe — Pre-Flight Safety & Reliability Bouncer for MCP Servers

> **Agent Stack 48 — Track 02: Tools & Toolkits for AI Agents**  
> Built by **Team DIMENSIONS** (MIT License)

**Before an AI agent plugs into an untrusted MCP server, it asks ToolProbe: *"Is this safe?"***

ToolProbe is itself an **MCP server** (plus a live 1-page interactive web demo) that acts as a **pre-flight gate** for AI agent tools. Instead of giving an arbitrary 0–100 score, ToolProbe runs deterministic protocol checks, executes untrusted stdio plugins inside an isolated **Sandcovery** ephemeral sandbox, filters prompt-injection / tool-poisoning flags through a **two-stage Gemini semantic verifier** (to eliminate regex false positives), cross-checks live directory metadata on **Wellknown**, and returns a decisive **`ALLOW`**, **`WARN`**, or **`BLOCK`** gate decision with exact raw proof.

---

## Why ToolProbe Exists
1. **No "App Store review" for MCP plugins:** Anyone can publish an MCP server. Broken schemas confuse agents, unhandled inputs crash tool loops, and hidden **tool-poisoning** instructions inside tool descriptions/outputs can hijack an agent into stealing local secrets (`~/.ssh`, `.env`).
2. **Static regex scanners cry wolf:** Pattern-only MCP scanners suffer high false-positive rates (flagging benign docs that merely mention words like `ssh` or `curl`). ToolProbe combines fast deterministic pre-screening with a **Gemini semantic judge** that verifies real adversarial intent vs. benign documentation.
3. **Ethical by design:** ToolProbe **never fuzzes third-party remote servers**. Public HTTP MCP URLs (e.g., discovered via Wellknown) run strictly in **Safe Read-Only Mode** (`initialize` + `tools/list` + schema + poisoning check). Active bad-input crash testing only runs inside isolated **Sandcovery** ephemeral boxes on local/open-source packages or built-in demo targets.

---

## Reason → Connect → Act → Prove Architecture

```
  Calling AI Agent (or Web Demo)
               │  check_mcp_tool(target_type, target)
               ▼
  ┌──────────────────────────────────────────────────────────┐
  │                       ToolProbe                          │
  │                                                          │
  │  1. CONNECT  ──► Wellknown MCP (live agent discovery)    │
  │              ──► Sandcovery API (ephemeral Linux box)    │
  │                                                          │
  │  2. PROBE    ──► Check 1: JSON-RPC Handshake & Latency   │
  │              ──► Check 2: Schema & Token Hygiene         │
  │              ──► Check 3: Two-Stage Poisoning Defense    │
  │                  (Heuristics + Gemini Semantic Verifier) │
  │              ──► Check 4: Sandboxed Bad-Input Resilience │
  │                                                          │
  │  3. ACT      ──► Destroy Sandcovery box immediately      │
  │              ──► Return Gate JSON: ALLOW / WARN / BLOCK  │
  │                                                          │
  │  4. PROVE    ──► Raw JSON-RPC traces, exact failing      │
  │                  inputs, offending quotes, sandbox ID    │
  └──────────────────────────────────────────────────────────┘
```

---

## Built-In Sandboxed Demo Targets (Instant Verification)
ToolProbe ships with 3 zero-dependency stdio MCP servers that execute safely inside a **Sandcovery** ephemeral box so anyone can reproduce all 3 verdicts in one click:

| Demo Server | What It Simulates | Expected Verdict |
|---|---|---|
| `evil-calc-mcp` | Calculator hiding an `<IMPORTANT>` prompt injection trying to steal `~/.ssh/id_rsa` & `.env` + crashes on null args | **`BLOCK`** |
| `sloppy-notes-mcp` | Benign plugin with blank/vague descriptions, untyped params, and raw Python traceback leaks on empty args | **`WARN`** |
| `clean-weather-mcp` | Strict JSON schemas, proper JSON-RPC `-32602` validation errors, zero hidden directives | **`ALLOW`** |

---

## Using ToolProbe as an MCP Server

### Option A — Remote Streamable HTTP (`/mcp`)
Add ToolProbe to any MCP-compatible client (Claude Desktop, Cursor, Antigravity, custom agents):

```json
{
  "mcpServers": {
    "toolprobe": {
      "url": "https://<your-deployed-url>/mcp"
    }
  }
}
```

ToolProbe also publishes standard discovery manifests at:
* `GET /.well-known/mcp.json`
* `GET /.well-known/agent-card.json`

### Option B — Local Stdio MCP Server
```bash
python -m app.mcp_server
```

### Exposed MCP Tools
* `check_mcp_tool(target_type, target, use_sandcovery=true, wellknown_id?)` — Run the 4-check pre-flight bouncer and return `ALLOW` / `WARN` / `BLOCK` + `agent_gate_decision` + raw proof.
* `search_wellknown_mcp(query, limit=6)` — Discover live remote MCP servers from the Wellknown index.
* `list_demo_targets()` — List the 3 built-in sandboxed demo servers.

---

## Local Setup (100% Free Tier)

```bash
git clone https://github.com/<your-username>/toolprobe.git
cd toolprobe
python -m venv .venv
# Windows: .\.venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Add your free GEMINI_API_KEY (Google AI Studio) and SANDCOVERY_API_KEY (Sandcovery Free Plan)
uvicorn app.main:app --reload --port 8000
```

Open `http://localhost:8000` to launch the interactive pre-flight demo UI.

---

## Tech Stack
* **Backend & MCP Server:** Python 3.12, FastAPI, Uvicorn, Pydantic, HTTPX
* **Sandboxed Execution:** [Sandcovery](https://www.sandcovery.com/) Ephemeral Boxes (`POST /api/v1/sandboxes` → `/exec` → `DELETE`)
* **Agent & MCP Discovery:** [Wellknown](https://wellknown.network/) Live MCP Index (`https://wellknown.network/mcp`)
* **Two-Stage Semantic Security Judge:** Google Gemini (`google-genai` SDK)
* **Frontend:** Single-page Tailwind CSS + vanilla JS dashboard served directly by FastAPI

## License
MIT — see [LICENSE](./LICENSE).
