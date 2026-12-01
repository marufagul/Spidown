"""
Spidown Read-Only Model Context Protocol (MCP) Handler.
Implements MCP Streamable HTTP JSON-RPC 2.0 (`POST /mcp`) so AI agents can
safely query local diagnostic findings without mutating Windows state.
"""

import json

MCP_PROTOCOL_VERSION = "2025-03-26"
SERVER_INFO = {
    "name": "spidown-diagnostics",
    "title": "Spidown Read-Only Windows Diagnostics",
    "version": "0.1.0",
}

MCP_TOOLS = [
    {
        "name": "spidown_get_summary",
        "description": (
            "Return live read-only Windows hardware, OS build, health score, Disk/RAM/pagefile "
            "metrics, power plan, and the 4 top diagnostic findings on this PC."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "spidown_list_items",
        "description": (
            "List audited items detected by Spidown (abandoned leftover folders, browser/dev/system caches, "
            "parent->child RAM process groups, telemetry services/tasks/startups, and Store Appx packages)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tab": {
                    "type": "string",
                    "enum": ["junk", "ram", "power", "svc", "apps"],
                    "description": "Filter by diagnostic category tab.",
                },
                "tier": {
                    "type": "string",
                    "enum": ["ok", "warn", "bad", "info"],
                    "description": "Filter by safety tier (ok=Safe, warn=Caution, bad=Protected, info=Read-Only Live App).",
                },
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring match against item name, path, or notes.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Maximum number of items to return (default 40).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "spidown_inspect_item",
        "description": (
            "Inspect full technical details for a specific Spidown item ID, including path, "
            "grouped child processes (PID + MB), plain-English safety rationale, and previewed PowerShell cmd/revert."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "description": "Exact item ID returned by spidown_list_items (e.g. 'ram_search_webview', 'orphan_1').",
                }
            },
            "required": ["id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "spidown_get_ram_trees",
        "description": (
            "Return aggregated parent-to-child memory attribution sorted descending by MB RAM, "
            "covering both background bloat (e.g. SearchHost->EdgeWebView2) and live active application families."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "spidown_get_hardware_power",
        "description": (
            "Return deep read-only hardware, S0 Modern Standby vs S3 sleep states, battery health mWh, "
            "hidden AC/DC PowerSettings indexes (LIDACTION, HIBERNATEIDLE, ASPM, PERFBOOSTMODE), dual-GPU "
            "D0/D3 power states, CPU/RAM DIMM topology, alternative browsers, and triggered Hidden Insights."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "spidown_trigger_rescan",
        "description": "Run a fresh read-only diagnostic sweep on the host Windows PC and return updated summary metrics.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]

MCP_RESOURCES = [
    {
        "uri": "spidown://scan/summary",
        "name": "System Pulse Summary",
        "description": "Live OS, Disk, RAM, Power Plan, Health Score, and top findings.",
        "mimeType": "application/json",
    },
    {
        "uri": "spidown://scan/hardware",
        "name": "Deep Hardware, Power & Dual-GPU Telemetry",
        "description": "S0/S3 sleep states, Battery mWh, hidden PowerSchemes indexes, GPU D0/D3 state, CPU & DIMMs.",
        "mimeType": "application/json",
    },
    {
        "uri": "spidown://scan/items",
        "name": "All Audited Diagnostic Items",
        "description": "Full sanitized list of junk, orphan, RAM, service, task, startup, and Appx items.",
        "mimeType": "application/json",
    },
    {
        "uri": "spidown://scan/findings",
        "name": "Top Diagnostic Findings",
        "description": "Concise top-4 actionable and posture findings.",
        "mimeType": "application/json",
    },
]


def _text_result(payload, is_error=False):
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
        "isError": is_error,
    }


def _summary_payload(scan_data):
    items = scan_data.get("items", [])
    return {
        "meta": scan_data.get("meta", {}),
        "findings": scan_data.get("findings", []),
        "hidden_insights": scan_data.get("hidden_insights", []),
        "totals": {
            "reclaimable_disk_gb": round(sum(i.get("size", 0) for i in items if not i.get("locked") and i.get("tier") != "info"), 2),
            "reclaimable_ram_mb": sum(i.get("ram", 0) for i in items if not i.get("locked") and i.get("tier") != "info"),
            "counts_by_tab": {
                t: len([i for i in items if i.get("tab") == t])
                for t in ("junk", "ram", "power", "svc", "apps")
            },
        },
    }


def _call_tool(name, args, get_scan_fn):
    args = args or {}
    if name == "spidown_trigger_rescan":
        scan = get_scan_fn(force=True)
        return _text_result(_summary_payload(scan))

    scan = get_scan_fn(force=False)
    items = scan.get("items", [])

    if name == "spidown_get_summary":
        return _text_result(_summary_payload(scan))

    if name == "spidown_list_items":
        tab = args.get("tab")
        tier = args.get("tier")
        q = (args.get("query") or "").strip().lower()
        limit = max(1, min(100, int(args.get("limit") or 40)))
        filtered = []
        for i in items:
            if tab and i.get("tab") != tab:
                continue
            if tier and i.get("tier") != tier:
                continue
            if q:
                hay = " ".join(str(i.get(k) or "") for k in ("id", "name", "path", "note", "evid")).lower()
                if q not in hay:
                    continue
            filtered.append({
                "id": i.get("id"),
                "tab": i.get("tab"),
                "group": i.get("g") or i.get("cat") or "",
                "name": i.get("name"),
                "tier": i.get("tier"),
                "locked": bool(i.get("locked")),
                "needs_admin": bool(i.get("needs_admin")),
                "size_gb": i.get("size"),
                "ram_mb": i.get("ram"),
                "path": i.get("path"),
                "note": i.get("note") or i.get("evid") or "",
            })
        return _text_result({"count": len(filtered), "items": filtered[:limit]})

    if name == "spidown_inspect_item":
        target_id = str(args.get("id") or "")
        match = next((i for i in items if i.get("id") == target_id), None)
        if not match:
            return _text_result({"error": f"Item '{target_id}' not found in current scan."}, is_error=True)
        return _text_result(match)

    if name == "spidown_get_hardware_power":
        return _text_result({
            "hardware": scan.get("meta", {}).get("hardware", {}),
            "hidden_insights": scan.get("hidden_insights", []),
            "power_items": [
                {
                    "id": i.get("id"),
                    "group": i.get("g"),
                    "name": i.get("name"),
                    "tier": i.get("tier"),
                    "locked": bool(i.get("locked")),
                    "needs_admin": bool(i.get("needs_admin")),
                    "note": i.get("note", ""),
                }
                for i in items if i.get("tab") == "power"
            ],
        })

    if name == "spidown_get_ram_trees":
        ram_items = sorted([i for i in items if i.get("ram")], key=lambda x: -x["ram"])
        return _text_result({
            "ram_overview": scan.get("meta", {}).get("ram", {}),
            "process_trees": [
                {
                    "id": i.get("id"),
                    "name": i.get("name"),
                    "ram_mb": i.get("ram"),
                    "tier": i.get("tier"),
                    "locked": bool(i.get("locked")),
                    "note": i.get("note", ""),
                    "children": i.get("kids", []),
                }
                for i in ram_items
            ],
        })

    return _text_result({"error": f"Unknown tool: {name}"}, is_error=True)


def _read_resource(uri, get_scan_fn):
    scan = get_scan_fn(force=False)
    if uri == "spidown://scan/summary":
        obj = _summary_payload(scan)
    elif uri == "spidown://scan/hardware":
        obj = {
            "hardware": scan.get("meta", {}).get("hardware", {}),
            "hidden_insights": scan.get("hidden_insights", []),
        }
    elif uri == "spidown://scan/items":
        obj = scan.get("items", [])
    elif uri == "spidown://scan/findings":
        obj = scan.get("findings", [])
    else:
        return None
    return [{"uri": uri, "mimeType": "application/json", "text": json.dumps(obj, indent=2)}]


def handle_mcp_jsonrpc(req, get_scan_fn):
    """
    Process a single JSON-RPC 2.0 MCP message cleanly.
    Returns (http_status, response_dict_or_None).
    """
    if not isinstance(req, dict):
        return 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}

    req_id = req.get("id")
    method = req.get("method") or ""
    params = req.get("params") or {}

    if method.startswith("notifications/"):
        return 202, None

    if method == "initialize":
        client_ver = params.get("protocolVersion") or MCP_PROTOCOL_VERSION
        return 200, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_ver if client_ver in ("2025-03-26", "2024-11-05") else MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": SERVER_INFO,
                "instructions": "Read-only Windows diagnostic analyzer. Never executes system mutations.",
            },
        }

    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        res = _call_tool(params.get("name"), params.get("arguments"), get_scan_fn)
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": res}

    if method == "resources/list":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES}}

    if method == "resources/read":
        contents = _read_resource(params.get("uri"), get_scan_fn)
        if contents is None:
            return 200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "Resource not found"}}
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {"contents": contents}}

    return 200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
