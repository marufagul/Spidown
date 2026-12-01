# Spidown UI/UX Design System & Frontend-Backend API Contract

This document defines the visual language, user experience principles, and JSON API contract between the **Spidown** backend engine (`127.0.0.1`) and the web dashboard UI (`ui/index.html`).

---

## 1. UX Design Principles ("Precision System Console")

1. **Graphite Instrumentation Surface (Dark & Light Themes):**
   - Neutral graphite surface ramp (`#090b0e` / `#11151b` dark, `#f5f7fa` / `#ffffff` light) + Signal Azure accent (`#3b89ff` / `#1d6de8`) + semantic status accents (`ok`, `warn`, `bad`).
   - Uses `Segoe UI Variable Display` / `Segoe UI Variable Text` / `Segoe UI` and `Cascadia Mono` / `Cascadia Code` monospace with `tabular-nums` for disk GB, RAM MB, mWh battery telemetry, PIDs, and PowerShell scripts.
   - Zero emoji in UI chrome — relies exclusively on inline monochrome `<svg>` icons (zero external CDN requests) and clear text badges.
2. **Zero Surprise Interactions:**
   - Sticky action bar shows selected Disk, RAM, and Tweak counts along with conditional Caution / Admin UAC badges, **Preview Script** (`POST /api/preview`), and **Apply**.
   - System Pulse includes a **Hide IP** privacy switch (`#mcpHideChk`) to mask the localhost MCP endpoint when screen-sharing or recording.
   - Protected OS-critical components (`tier: "bad", locked: true`) render with a Lock icon and cannot be selected or mutated.
   - Read-only telemetry rows (`tier: "info", locked: true`) provide active process tree visibility without risk of accidental termination.
3. **Command Inspector Drawer:**
   - Clicking any row or terminal icon slides open a right-side inspector displaying Safety Tier, Resource Path/Footprint, Plain-English *What* & *Why*, Exact PowerShell command (`cmd`), and Revert command (`rev`).

---

## 2. Frontend <-> Backend JSON API Contract

### `GET /api/scan` & `POST /api/rescan` (Read-Only)
Returns the live measured state of the Windows machine (types shown below; all values originate from live local telemetry):

```json
{
  "meta": {
    "os": "string",
    "hostname": "string",
    "build": "string",
    "uptime": "string",
    "power_plan": "string",
    "health_score": 0,
    "disk": { "total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "pct": 0 },
    "ram": { "total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "pagefile_gb": 0.0, "top_consumer": "string" },
    "counts": { "processes": 0, "tasks": 0, "appx": 0 }
  },
  "findings": [
    {
      "goto": "junk | ram | svc | apps",
      "icon": "string",
      "cls": "ok | warn | acc | red",
      "title": "string",
      "sub": "string"
    }
  ],
  "items": [
    {
      "id": "string",
      "tab": "junk | ram | svc | apps",
      "tier": "ok | warn | bad | info",
      "sel": false,
      "locked": false,
      "needs_admin": false,
      "name": "string",
      "what": "string",
      "why": "string",
      "cmd": "string",
      "rev": "string"
    }
  ],
  "hidden_insights": [
    {
      "id": "string",
      "severity": "ok | warn | acc",
      "badge": "string",
      "title": "string",
      "detail": "string",
      "action_id": "string",
      "goto_tab": "power"
    }
  ]
}
```

### `GET /api/prefs` & `POST /api/prefs` (Requires `X-Spidown-Token` Header)
Persists non-sensitive UI preferences (`hide_insights_modal`, `hide_mcp_ip`) inside `Spidown/logs/spidown_prefs.json` so choices survive ephemeral restarts across different ports.

### `POST /api/action/open` (Requires `X-Spidown-Token` Header)
Executes strictly allowlisted non-destructive local utilities (`graphics_settings`, `power_options`, `battery_report`, `sleep_study`).

### `GET /api/snapshot` & `POST /api/snapshot` (Requires `X-Spidown-Token` Header)
Saves (`POST`) and compares (`GET`) before/after baseline snapshots inside `Spidown/logs/Spidown_Baseline.json` (returning delta free disk GB, RAM MB, tasks, processes, and health score).

### Headless CLI Export (`python backend/server.py --scan-json [path]`)
Runs the read-only sweep without opening a web server or browser and prints sanitized JSON to stdout (`-`) or writes cleanly to the specified file path.

### `POST /api/preview` (Requires `X-Spidown-Token` Header)
Accepts selected `ids` and options (`gpo_lock`, `deprovision_appx`, `restore_point`, `recycle_bin`), validates against the allowlist, and returns the exact combined `apply_script`, `revert_script`, `needs_admin`, and `count` without modifying the system.

### `POST /api/apply` (Requires `X-Spidown-Token` Header)
Accepts **only** trusted item IDs (`ids`, `gpo_lock`, `deprovision_appx`, `restore_point`, `recycle_bin` — never raw shell code from the client), generates timestamped scripts in `Spidown/logs/`, creates a System Restore Point, and runs once cleanly.

### `GET /api/apply/status`
Streams execution progress (`step` 0–4) plus structured per-item outcome entries (`results`: `{id, name, status, detail}`) from `Spidown_Status_*.json`.

### `GET /api/mcp/info` (Requires `X-Spidown-Token` Header)
Returns the active local read-only MCP endpoint metadata (`url`, `endpoint`, `port`, `tools`) so the System Pulse card can display or mask the MCP IP cleanly.

### `POST /mcp` (Read-Only Model Context Protocol — Streamable HTTP JSON-RPC 2.0)
Requires `Host` (`127.0.0.1` / `localhost`) and `MCP_TOKEN` (`Authorization: Bearer`, `X-Spidown-Token`, or `?token=`). Handles `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call` (`spidown_get_summary`, `spidown_get_hardware_power`, `spidown_list_items`, `spidown_inspect_item`, `spidown_get_ram_trees`, `spidown_trigger_rescan`), `resources/list` (including `spidown://scan/hardware`), and `resources/read` strictly read-only.
