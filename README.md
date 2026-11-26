<div align="center">

# Spidown

**Stop checking blind debloat boxes. Measure what is actually eating your disk and RAM first.**

[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=flat-square&logo=windows&logoColor=white)](#quick-start)
[![Python 3.10+ Stdlib](https://img.shields.io/badge/Dependencies-Zero%20pip%20packages-2563eb?style=flat-square)](#requirements)
[![No Packed EXE](https://img.shields.io/badge/Binaries-Zero%20(100%25%20Plain%20Text)-16a34a?style=flat-square)](#safety-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](LICENSE)

[Quick Start](#quick-start) · [Why Diagnostic-First](#why-diagnostic-first) · [What It Analyzes](#what-it-analyzes) · [Safety Architecture](#safety-architecture) · [Roadmap](#roadmap)

</div>

---

Every Windows debloater hands you a static wall of checkboxes without ever looking at *your* machine. Worse, many ship as compiled `.exe` wrappers that trigger Defender false positives—or blindly kill shared components like `EdgeWebView2` and `Print Spooler` without warning you what breaks.

**Spidown works backwards from Task Manager and disk telemetry:**

1. **Runs 100% read-only first (no UAC prompt needed)** — maps parent-to-child process trees (`SearchHost.exe` quietly spawning half a dozen hidden `msedgewebview2.exe` workers), cross-references `Program Files`, `ProgramData`, and `AppData` against the Uninstall Registry to expose abandoned leftover folders, and checks `StartupApproved` flags so disabled items aren't misreported.
2. **Simulates exact impact before touching a single byte** — watch live GB freed, MB of RAM reclaimed, Caution warnings, and whether UAC elevation will even be needed update dynamically as you toggle switches.
3. **Shows you the whole PowerShell script upfront** — inspect individual commands in the side drawer, or click **Preview Script** to audit the complete combined Apply & Revert scripts before approving anything.

```text
  [1] Spidown.bat (Standard User)
       └── Pure stdlib Python server on 127.0.0.1:<random_port> + 256-bit CSRF token
       └── Opens borderless Edge / Chrome app window (100% offline UI, zero external CDN calls)

  [2] Read-Only Diagnostic Sweep
       └── Disk & Orphans · Browser/Dev/System Caches · Parent->Child RAM · Services/Tasks/Startup/Appx

  [3] Preview -> Checkpoint -> Single UAC -> Revert_Changes.ps1
       └── Audits combined script -> Creates Restore Point -> Sends orphans to Recycle Bin -> Saves rollback
```

---

## Quick Start

### Requirements
- **OS:** Windows 10 or Windows 11
- **Python:** 3.10+ *(uses Python's standard library only — zero `pip install` packages)*
- **PowerShell:** Built-in Windows PowerShell 5.1+
- **Browser:** Microsoft Edge or Google Chrome *(automatically launched in `--app` mode)*

### Run Locally
```powershell
git clone https://github.com/marufagul/Spidown.git
cd Spidown
.\Spidown.bat
```
Or via PowerShell:
```powershell
.\Spidown.ps1
```
Scanning starts immediately without an Administrator UAC prompt. Elevation is only requested if you choose to **Apply** changes that modify `HKLM` policies, system services, scheduled tasks, or system directories.

---

## Why Diagnostic-First

| Tool | Model | Where Spidown Differs |
| :--- | :--- | :--- |
| **WinUtil** *(Chris Titus Tech)* | Static tweaks & WinGet installer matrix | Measures *your* machine first instead of offering a generic static checklist; tracks dead leftover vendor folders. |
| **Win11Debloat** *(Raphire)* | Interactive CLI / script presets | Provides a visual browser dashboard with parent-child RAM trees, caution notes, and full script preview before running. |
| **Bloatynosy** *(BuiltbyBel)* | Compiled C# desktop assistant | Zero compiled `.exe` binaries — every line of Python, PowerShell, HTML, and JSON rule logic sits in plain text on disk. |
| **Winhance** *(memstechtips)* | Conservative PowerShell GUI toggles | Attributes hidden WebView2 worker trees, scans orphaned `AppData` directories safely, and snapshots prior states per item. |

---

## What It Analyzes

### 1. System Pulse
Live hardware & session overview: weighted health posture score, `C:` SSD free/used metrics, physical RAM + pagefile commit pressure, top consumer callout, active Windows Power Plan, uptime, and four clickable findings cards that jump straight to each bottleneck.

### 2. Junk, Cache & Orphan Hunter
- **Abandoned Leftovers (Orphans):** Walks `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData\Local`, and `AppData\Roaming`, cross-referencing active Uninstall registry entries, installed Appx packages, active Windows services, running process paths, and `PATH` directories. Folders containing `.lic`, `.sqlite`, `.db`, or `.kdbx` files are automatically downgraded from **Safe** to **Caution**. Deleted folders move to the **Windows Recycle Bin** by default for 30-day recovery.
- **Multi-Profile Browser Caches:** Enumerates all profiles (`Default`, `Profile 1..N`) across Chrome, Edge, Opera, Opera GX, Brave, and Firefox without touching passwords, bookmarks, or EdgeWebView2 runtime files.
- **Developer Package Caches:** Measures `npm`, `pip`, `uv`, `Yarn`, `pnpm`, `node-gyp`, `Electron`, `Playwright`, Rust `Cargo`, `Gradle`, and `Go` build caches.
- **Windows System Caches:** `User %TEMP%` (7+ days), `C:\Windows\Temp` (7+ days), `DirectX Shader Cache`, `Explorer thumbcache_*.db`, `Windows Error Reporting (WER)` queues, `EdgeUpdate\Download`, `Delivery Optimization Cache`, `NVIDIA Downloader`, `SoftwareDistribution\Download`, and `Package Cache`.

### 3. RAM & Parent -> Child Process Trees
Task Manager lists processes flatly. Spidown walks `Win32_Process` `ParentProcessId` links to aggregate child WebView2 renderers under their host (`SearchHost.exe`, `Widgets`, `Copilot.exe`, `IGCC`, `Teams`, `OneDrive`, `Phone Link`), plus surfaces the heaviest uncategorized running applications in a **read-only telemetry** section so you get complete visibility without risking accidental app kills.

### 4. Services, Scheduled Tasks, Startup & Tuning
- **Telemetry & Diagnostics:** `DiagTrack`, `dmwappushservice`, `DPS`, `PcaSvc`, `MapsBroker`, `WerSvc`, `NvTelemetryContainer`, `CompatTelRunner`, `CEIP`, `SoftLanding`.
- **Updaters, Search & Gaming:** `WSearch` *(with Everything Search caution warning)*, `DoSvc` (HTTP-only `DODownloadMode=0`), `SysMain`, Xbox Live services & `GameDVR`, Edge/Browser background update tasks.
- **Startup Verifier:** Cross-checks `HKCU`/`HKLM` `Run` keys with `StartupApproved\Run` binary flags and checks disk paths to spotlight broken orphaned startup keys.
- **Hard-Locked Allowlist:** `Print Spooler`, `Microsoft Defender (WinDefend)`, `WLAN AutoConfig`, `Bluetooth Support`, `Windows Audio`, and `EdgeWebView2 Runtime` cannot be enabled or mutated via UI or API.

### 5. Store Apps & Reinstall Prevention
Inspects installed Appx bloat packages with real on-disk footprint sizes and lets you toggle `DisableWindowsConsumerFeatures` across `CloudContent` and `WindowsStore` policies so Windows Feature Updates don't silently reinstall consumer apps.

---

## Safety Architecture

- **Loopback + 256-Bit Token Isolation:** HTTP server binds strictly to `127.0.0.1` on an ephemeral port, enforces `Host` header validation (`127.0.0.1` / `localhost` only), and rejects unauthenticated requests lacking `X-Spidown-Token`.
- **No Shell Execution From Browser:** `/api/preview` and `/api/apply` accept **only item IDs**, never arbitrary shell commands. Protected (`bad`) and read-only (`info`) items are stripped server-side inside `backend/executor.py` even if requested directly via HTTP.
- **System Restore Point + Full State Snapshots:** Runs `Checkpoint-Computer` (`Before_Spidown_YYYYMMDD`) and records exact prior service `StartupType` and power scheme GUIDs into `Spidown/logs/Revert_Changes_<TIMESTAMP>.ps1`.

---

## Built-In Read-Only MCP Server (AI Agent Integration)

Whenever Spidown launches, it also exposes a **read-only Model Context Protocol (MCP)** endpoint (`Streamable HTTP` / JSON-RPC 2.0) on `127.0.0.1` alongside the dashboard:

```text
http://127.0.0.1:<port>/mcp?token=<MCP_TOKEN>
```

You can inspect, copy the URL or ready-to-paste `mcpServers` JSON snippet, or mask the MCP IP on screen anytime using the **Hide IP** switch on System Pulse (useful when recording or screen-sharing).

### Available Read-Only MCP Tools
- `spidown_get_summary` — Live OS build, health posture, Disk/RAM/pagefile/power metrics, and top 4 findings.
- `spidown_list_items` — Filter scanned items by `tab` (`junk`, `ram`, `svc`, `apps`), safety `tier` (`ok`, `warn`, `bad`, `info`), or search query.
- `spidown_inspect_item` — Inspect full folder paths, child PID breakdowns, safety reasoning, and exact command/revert previews for an item ID.
- `spidown_get_ram_trees` — Pull parent->child RAM process attribution trees across both background bloat and active running applications.
- `spidown_trigger_rescan` — Re-run the read-only diagnostic sweep and return updated metrics.

```json
{
  "mcpServers": {
    "spidown": {
      "url": "http://127.0.0.1:<port>/mcp?token=<MCP_TOKEN>"
    }
  }
}
```

> **Strict Separation:** The MCP server is **100% read-only**. Connected AI agents can analyze your machine's scan data and explain trade-offs, but cannot mutate files, services, tasks, or registry keys through MCP.

---

## Roadmap (Future Goals — Not Completed Yet)

`v0.1.0` establishes the read-only diagnostic engine, UI dashboard, full script previewer, rollback generator, and read-only MCP endpoint. Deeper Windows internals coverage is planned for upcoming releases—where deeper work belongs in future versions:

1. **Provisioned Store Bloat (`Remove-AppxProvisionedPackage -Online`)** so removed built-in apps stay gone across new profiles and major feature updates.
2. **Much deeper Windows Service, Task & Shell Startup catalogs** (35–60+ safe/optional services, `RetailDemo`, telemetry tasks across `Appraiser`/`DiskDiagnostic`, and Shell `StartupApproved\StartupFolder` shortcuts).
3. **Deep Windows 11 Privacy & AI Controls** (Windows Recall / AI policies, Edge Sidebar/Shopping/Telemetry policies, full OneDrive uninstaller + File Explorer sidebar cleanup, Explorer ads/suggestions).
4. **One-Click Tuning Profiles** (`Safe Minimal`, `Laptop Battery & Gaming`, `Strict Privacy`) so users don't have to pick dozens of switches individually.

---

## Architecture & Contributing

- [Technical Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md) — Collectors, orphan detection heuristic, localhost security model, and rollback pipeline.
- [UI/UX System & API Contract (`docs/UI_UX_SYSTEM.md`)](docs/UI_UX_SYSTEM.md) — Visual tokens and JSON endpoints (`/api/scan`, `/api/preview`, `/api/apply`, `/api/apply/status`, `/api/revert/*`).

Pull requests adding safe Windows telemetry rules, cache definitions in [`backend/rules/`](backend/rules), or collector improvements are welcome. Licensed under the [MIT License](LICENSE).
