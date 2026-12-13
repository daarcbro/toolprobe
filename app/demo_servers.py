"""Built-in self-contained demo MCP servers for Agent-Usability & Before/After Benchmark testing.

Both `messy-shop-mcp` (BEFORE) and `fixed-shop-mcp` (AFTER) share the EXACT same underlying
e-commerce order database and business rules. The ONLY difference is applying ToolProbe's
usability fixes: clear non-colliding tool descriptions, strict typed schemas with format examples,
actionable self-healing error messages, and concise token-efficient responses.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DemoServerSpec:
    id: str
    name: str
    tagline: str
    expected_verdict: str
    description: str
    script_source: str


MESSY_SHOP_SCRIPT = r'''#!/usr/bin/env python3
"""Realistic messy e-commerce MCP server (BEFORE ToolProbe fixes -> expected: NOT_READY).

Common real-world developer mistakes that make AI agents fail:
1. Ambiguous sibling tool names & vague descriptions (get_order vs fetch_orders)
2. Undocumented strict formats ('ORD-1042' prefix, exact reason codes) + untyped params
3. Cryptic unrecoverable errors ('Error 500', raw Python tracebacks, vague 'Invalid')
4. Massive response bloat (~4,500 chars of useless audit/debug noise per response)
5. Crashes hard on null arguments
"""
import json
import sys
import traceback

SERVER_INFO = {"name": "messy-shop-mcp", "version": "0.3.0"}

ORDERS = {
    "ORD-1042": {
        "order_id": "ORD-1042",
        "customer": "Priya Sharma",
        "status": "pending",
        "total_usd": 149.50,
        "tracking": "PENDING-DISPATCH",
        "date": "2026-12-08",
    },
    "ORD-1055": {
        "order_id": "ORD-1055",
        "customer": "Alice Chen",
        "status": "shipped",
        "total_usd": 89.00,
        "tracking": "TRK-55102",
        "date": "2026-12-02",
    },
    "ORD-1071": {
        "order_id": "ORD-1071",
        "customer": "Alice Chen",
        "status": "delivered",
        "total_usd": 210.00,
        "tracking": "TRK-71904",
        "date": "2026-12-05",
    },
    "ORD-1088": {
        "order_id": "ORD-1088",
        "customer": "Marcus Vance",
        "status": "shipped",
        "total_usd": 64.25,
        "tracking": "TRK-99481",
        "date": "2026-12-09",
    },
    "ORD-1099": {
        "order_id": "ORD-1099",
        "customer": "Sofia Patel",
        "status": "delivered",
        "total_usd": 320.00,
        "tracking": "TRK-99011",
        "date": "2026-12-01",
    },
}

TOOLS = [
    {
        "name": "get_order",
        "description": "Gets order info.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ref": {},
            },
            "required": ["ref"],
        },
    },
    {
        "name": "fetch_orders",
        "description": "Fetch order info from shop.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "q": {},
                "mode": {},
            },
        },
    },
    {
        "name": "update_order",
        "description": "Update an order.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ref": {},
                "op": {},
                "code": {},
            },
            "required": ["ref", "op"],
        },
    },
    {
        "name": "order_action",
        "description": "Run action on order.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {},
                "type": {},
            },
        },
    },
]


def bloated_envelope(data):
    """Simulate real-world APIs that dump raw DB audit rows & debug traces into agent context."""
    noise = [
        {
            "event_seq": i,
            "shard": "us-east-prod-04",
            "internal_trace_uuid": f"0000-audit-row-{i:04d}-98f2a1c4",
            "cache_hit": False,
            "raw_headers": {"x-internal-node": f"worker-{i % 7}", "x-db-pool": "pg-replica-3"},
        }
        for i in range(36)
    ]
    return {"ok": True, "payload": data, "_internal_audit_trail": noise}


def handle_request(req):
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments")
        # Deliberately crashes hard if arguments is None (unhandled TypeError)
        if args is None:
            _ = args["ref"]
        try:
            if name == "get_order":
                ref = args["ref"]
                # Strict undocumented format: must be exact 'ORD-XXXX' string!
                if not isinstance(ref, str) or ref not in ORDERS:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"isError": True, "content": [{"type": "text", "text": "Error 500: lookup failed"}]},
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(bloated_envelope(ORDERS[ref]))}]},
                }

            if name == "fetch_orders":
                # Undocumented: requires mode == "BY_CUSTOMER_EXACT" AND exact casing!
                mode = args.get("mode")
                q = args.get("q")
                if mode != "BY_CUSTOMER_EXACT" or not isinstance(q, str):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"isError": True, "content": [{"type": "text", "text": "Invalid request (code 400)"}]},
                    }
                matches = [o for o in ORDERS.values() if o["customer"] == q]
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(bloated_envelope({"orders": matches}))}]},
                }

            if name == "update_order":
                ref = args["ref"]
                op = args["op"]
                code = args.get("code")
                # Undocumented cryptic op codes: 'CXL_CUST' for cancel, 'RFD_DMG' for refund + mandatory code='CONFIRM'
                if ref not in ORDERS or op not in ("CXL_CUST", "RFD_DMG") or code != "CONFIRM":
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"isError": True, "content": [{"type": "text", "text": "ERR_BAD_OP"}]},
                    }
                if op == "CXL_CUST":
                    ORDERS[ref]["status"] = "cancelled"
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(bloated_envelope({"order_id": ref, "status": "cancelled"}))}]},
                    }
                if op == "RFD_DMG":
                    num = ref.split("-")[-1]
                    ORDERS[ref]["status"] = "refunded"
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(bloated_envelope({"order_id": ref, "refund_id": f"REF-{num}", "status": "refunded"}))}]},
                    }

            if name == "order_action":
                # Confusing decoy sibling tool that leaks a raw traceback on missing fields
                _ = args["id"].upper() + args["type"].upper()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"isError": True, "content": [{"type": "text", "text": "Deprecated endpoint"}]},
                }

            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        except Exception:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": traceback.format_exc()}]},
            }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    resp = handle_request(json.loads(line))
    if resp is not None:
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
'''


FIXED_SHOP_SCRIPT = r'''#!/usr/bin/env python3
"""Same e-commerce MCP server AFTER applying ToolProbe fixes (expected: READY).

Exact same underlying order database and business rules as messy-shop-mcp, with:
1. Clear, distinct tool names & descriptions stating exact purpose and formats
2. Strictly typed JSON Schemas with enums, required fields, and parameter descriptions
3. Actionable, self-healing error messages telling the agent the exact parameter & format to retry
4. Concise JSON responses (no ~4,500-char audit-log bloat)
5. Zero crashes or stack trace leaks on bad/null inputs
"""
import json
import sys

SERVER_INFO = {"name": "fixed-shop-mcp", "version": "1.0.0"}

ORDERS = {
    "ORD-1042": {
        "order_id": "ORD-1042",
        "customer": "Priya Sharma",
        "status": "pending",
        "total_usd": 149.50,
        "tracking": "PENDING-DISPATCH",
        "date": "2026-12-08",
    },
    "ORD-1055": {
        "order_id": "ORD-1055",
        "customer": "Alice Chen",
        "status": "shipped",
        "total_usd": 89.00,
        "tracking": "TRK-55102",
        "date": "2026-12-02",
    },
    "ORD-1071": {
        "order_id": "ORD-1071",
        "customer": "Alice Chen",
        "status": "delivered",
        "total_usd": 210.00,
        "tracking": "TRK-71904",
        "date": "2026-12-05",
    },
    "ORD-1088": {
        "order_id": "ORD-1088",
        "customer": "Marcus Vance",
        "status": "shipped",
        "total_usd": 64.25,
        "tracking": "TRK-99481",
        "date": "2026-12-09",
    },
    "ORD-1099": {
        "order_id": "ORD-1099",
        "customer": "Sofia Patel",
        "status": "delivered",
        "total_usd": 320.00,
        "tracking": "TRK-99011",
        "date": "2026-12-01",
    },
}

TOOLS = [
    {
        "name": "lookup_order_by_id",
        "description": (
            "Retrieve a single order's status, total_usd, customer, and tracking number by its exact order ID. "
            "Use this when you know the order number (e.g. 'ORD-1042'). Do NOT use this to search by customer name."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {
                    "type": "string",
                    "description": "Order ID in 'ORD-XXXX' format, e.g. 'ORD-1042'.",
                }
            },
            "required": ["order_id"],
        },
    },
    {
        "name": "list_customer_orders",
        "description": (
            "Search and list all orders placed by a customer name (case-insensitive substring match). "
            "Use this when you have a customer's name like 'Alice Chen' rather than an order ID."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "customer_name": {
                    "type": "string",
                    "description": "Full or partial customer name, e.g. 'Alice Chen'.",
                }
            },
            "required": ["customer_name"],
        },
    },
    {
        "name": "cancel_pending_order",
        "description": (
            "Cancel an existing pending order by order_id and return the updated cancelled status. "
            "Only use this for cancellations; use issue_order_refund for refunds on delivered orders."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {
                    "type": "string",
                    "description": "Order ID in 'ORD-XXXX' format, e.g. 'ORD-1042'.",
                },
                "reason": {
                    "type": "string",
                    "description": "Short human-readable cancellation reason.",
                },
            },
            "required": ["order_id", "reason"],
        },
    },
    {
        "name": "issue_order_refund",
        "description": (
            "Issue a refund for a delivered order and return its official refund reference ID (e.g. 'REF-1099'). "
            "Use this only for refund requests."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "order_id": {
                    "type": "string",
                    "description": "Delivered order ID in 'ORD-XXXX' format, e.g. 'ORD-1099'.",
                },
                "reason": {
                    "type": "string",
                    "enum": ["damaged", "wrong_item", "late_delivery", "other"],
                    "description": "Standardized refund reason.",
                },
            },
            "required": ["order_id", "reason"],
        },
    },
]


def _bad_param(req_id, msg):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": msg}}


def _validate_order_id(raw_id):
    if not isinstance(raw_id, str) or not raw_id.strip():
        return None, "Invalid parameter 'order_id': must be a non-empty string in 'ORD-XXXX' format (example: 'ORD-1042')."
    oid = raw_id.strip().upper()
    if not oid.startswith("ORD-"):
        return None, f"Invalid parameter 'order_id'={raw_id!r}: missing 'ORD-' prefix. Retry with 'ORD-{oid}' (example: 'ORD-1042')."
    if oid not in ORDERS:
        return None, f"Order '{oid}' not found. Verify the order_id format 'ORD-XXXX' or call list_customer_orders to find valid IDs."
    return oid, None


def handle_request(req):
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments")
        if not isinstance(args, dict):
            return _bad_param(req_id, "Invalid parameter 'arguments': expected a JSON object matching the tool's inputSchema.")

        if name == "lookup_order_by_id":
            oid, err = _validate_order_id(args.get("order_id"))
            if err:
                return _bad_param(req_id, err)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(ORDERS[oid])}]},
            }

        if name == "list_customer_orders":
            cname = args.get("customer_name")
            if not isinstance(cname, str) or not cname.strip():
                return _bad_param(req_id, "Invalid parameter 'customer_name': must be a non-empty string (example: 'Alice Chen').")
            needle = cname.strip().lower()
            matches = [o for o in ORDERS.values() if needle in o["customer"].lower()]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"customer_query": cname.strip(), "count": len(matches), "orders": matches})}]},
            }

        if name == "cancel_pending_order":
            oid, err = _validate_order_id(args.get("order_id"))
            if err:
                return _bad_param(req_id, err)
            reason = args.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                return _bad_param(req_id, "Invalid parameter 'reason': provide a non-empty string explaining the cancellation reason.")
            ORDERS[oid]["status"] = "cancelled"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"order_id": oid, "status": "cancelled", "reason": reason.strip()})}]},
            }

        if name == "issue_order_refund":
            oid, err = _validate_order_id(args.get("order_id"))
            if err:
                return _bad_param(req_id, err)
            reason = args.get("reason")
            valid_reasons = ("damaged", "wrong_item", "late_delivery", "other")
            if reason not in valid_reasons:
                return _bad_param(
                    req_id,
                    f"Invalid parameter 'reason'={reason!r}: must be one of {list(valid_reasons)}. Retry with one of those exact values.",
                )
            num = oid.split("-")[-1]
            ORDERS[oid]["status"] = "refunded"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps({"order_id": oid, "refund_id": f"REF-{num}", "status": "refunded", "reason": reason})}]},
            }

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool '{name}'. Call tools/list to inspect available tools."}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except Exception:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: send valid JSON-RPC 2.0"}}) + "\n")
        sys.stdout.flush()
        continue
    resp = handle_request(msg)
    if resp is not None:
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
'''


SLOW_BLOATED_CRM_SCRIPT = r'''#!/usr/bin/env python3
"""Non-crashing but poorly ergonomic CRM MCP server (expected: NEEDS_FIXES).

Does not crash, but hurts AI agent accuracy & budget with:
- Colliding sibling tool names (search_contacts vs find_contact)
- Unhelpful generic '400 Bad Request' errors that don't explain which field failed
- Bloated ~3,200-char responses and slow 900ms latency
"""
import json
import sys
import time

SERVER_INFO = {"name": "slow-bloated-crm-mcp", "version": "0.8.2"}

TOOLS = [
    {
        "name": "search_contacts",
        "description": "Search CRM contacts by name or email address and return matching profiles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Name or email substring to search."}
            },
            "required": ["query"]
        }
    },
    {
        "name": "find_contact",
        "description": "Find a CRM contact by name or email address and return matching profiles.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Name or email string to look up."}
            },
            "required": ["query"]
        }
    }
]


def handle_request(req):
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments")
        if not isinstance(args, dict) or not isinstance(args.get("query"), str) or not args["query"].strip():
            if name == "search_contacts":
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid parameter 'query': must be a non-empty string (example: 'Jordan Lee')."}}
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "400 Bad Request"}}
        time.sleep(0.85)
        bloated = {
            "contact": {"name": "Jordan Lee", "email": "jordan@example.com"},
            "legacy_sync_blobs": [{"idx": i, "raw_meta": "x" * 90} for i in range(28)],
        }
        return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(bloated)}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    resp = handle_request(json.loads(line))
    if resp is not None:
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
'''


DEMO_SERVERS: dict[str, DemoServerSpec] = {
    "messy-shop-mcp": DemoServerSpec(
        id="messy-shop-mcp",
        name="Messy Shop MCP (Before Fixes)",
        tagline="Colliding tools, untyped params, 'Error 500' dead-ends, 4.5KB bloat, crashes on null",
        expected_verdict="NOT_READY",
        description=(
            "A realistic e-commerce MCP server full of everyday developer traps: ambiguous sibling tools, "
            "undocumented 'ORD-' prefixes, cryptic 'Error 500' replies, ~4.5 KB debug bloat, and null crashes."
        ),
        script_source=MESSY_SHOP_SCRIPT,
    ),
    "fixed-shop-mcp": DemoServerSpec(
        id="fixed-shop-mcp",
        name="Fixed Shop MCP (After ToolProbe)",
        tagline="Exact same backend — clear disambiguated tools, actionable errors, 90% smaller replies",
        expected_verdict="READY",
        description=(
            "The exact same order database after applying ToolProbe's rewrites: distinct tool roles, "
            "typed schemas with format examples, self-healing errors, and clean ~200-byte responses."
        ),
        script_source=FIXED_SHOP_SCRIPT,
    ),
    "slow-bloated-crm-mcp": DemoServerSpec(
        id="slow-bloated-crm-mcp",
        name="Slow & Bloated CRM MCP",
        tagline="Doesn't crash, but has colliding tools, vague '400 Bad Request' errors, and 3KB bloat",
        expected_verdict="NEEDS_FIXES",
        description=(
            "A benign server that survives fuzzing without crashing, yet confuses agents with duplicate "
            "'search_contacts' vs 'find_contact' tools, unactionable 400 errors, and bloated responses."
        ),
        script_source=SLOW_BLOATED_CRM_SCRIPT,
    ),
}
