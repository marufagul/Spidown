<div align="center">

# Spidown

**Stop checking blind debloat boxes. Measure what is actually eating your disk and RAM first.**

[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?style=flat-square&logo=windows&logoColor=white)](#quick-start)
[![Python 3.10+ Stdlib](https://img.shields.io/badge/Dependencies-Zero%20pip%20packages-2563eb?style=flat-square)](#requirements)
[![No Packed EXE](https://img.shields.io/badge/Binaries-Zero%20(100%25%20Plain%20Text)-16a34a?style=flat-square)](#safety-architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](LICENSE)

[Quick Start](#quick-start) · [Why Diagnostic-First](#why-diagnostic-first) · [What It Analyzes](#what-it-analyzes) · [Safety Architecture](#safety-architecture) · [MCP Server](#built-in-read-only-mcp-server-ai-agent-integration) · [Roadmap](#roadmap) · [Community](#community--standards)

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

### 4. Power, Dual-GPU & Hidden Windows Settings (Dedicated Tab)
- **Modern Standby (S0) Lid & Idle Hibernate Shield:** Detects `Standby (S0)` laptops lacking S3 sleep and protects against closed-lid overheating/battery drain (`LIDACTION=2` on battery, `10-min HIBERNATEIDLE=600` fallback, `PCIe ASPM=2` max savings across Balanced & Active schemes, while keeping AC fast Sleep).
- **Dual-GPU Zero-Watt Switching & `DEVPKEY_Device_PowerData` Telemetry:** Checks integrated vs discrete GPUs without waking NVIDIA/AMD drivers (`D3 Off · 0W` vs `D0 Awake`) and configures global Desktop Power Saving (`DirectXUserGlobalSettings = GpuPreference=1;`) so Optimus auto-wakes your discrete GPU only for games/3D/CUDA.
- **Native Battery Wear & Hidden Controls:** Reads `powercfg /batteryreport /xml` unprivileged (`Design` vs `Full Charge mWh` health %), exposes hidden `PERFBOOSTMODE` CPU boost tuning, unlocks `Ultimate Performance` (`e9a42b02-...`) with an S0 laptop battery guard, toggles `Fast Startup` without touching Hibernate, creates Desktop `God Mode`, and provides a guarded **Microsoft Edge Purge** (`--force-uninstall` + reinstall lock) strictly unlocked only when another browser (`Chrome`, `Firefox`, `Opera`, `Brave`) is verified installed while keeping `EdgeWebView2` intact.
- **First-Run Hidden Insights Modal:** Automatically highlights hardware-specific hidden discoveries on launch with **Close for now** and **Don't show again** persisted across sessions in `logs/spidown_prefs.json`.

### 5. Services, Scheduled Tasks, Startup & Tuning
- **Telemetry & Diagnostics:** `DiagTrack`, `dmwappushservice`, `DPS`, `PcaSvc`, `MapsBroker`, `WerSvc`, `NvTelemetryContainer`, `CompatTelRunner`, `CEIP`, `SoftLanding`.
- **Updaters, Search & Gaming:** `WSearch` *(with Everything Search caution warning)*, `DoSvc` (HTTP-only `DODownloadMode=0`), `SysMain`, Xbox Live services & `GameDVR`, Edge/Browser background update tasks.
- **Startup Verifier:** Cross-checks `HKCU`/`HKLM` `Run` keys with `StartupApproved\Run` binary flags and checks disk paths to spotlight broken orphaned startup keys.
- **Hard-Locked Allowlist:** `Print Spooler`, `Microsoft Defender (WinDefend)`, `WLAN AutoConfig`, `Bluetooth Support`, `Windows Audio`, and `EdgeWebView2 Runtime` cannot be enabled or mutated via UI or API.

### 6. Store Apps & Reinstall Prevention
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
- `spidown_get_summary` — Live OS build, health posture, Disk/RAM/pagefile/power metrics, hardware profile, and top findings.
- `spidown_get_hardware_power` — Deep S0/S3 sleep states, battery health `mWh`, hidden AC/DC `PowerSettings` indexes (`LIDACTION`, `HIBERNATEIDLE`, `ASPM`, `PERFBOOSTMODE`), dual-GPU `D0`/`D3` states, CPU/DIMM topology, alternative browsers, and triggered Hidden Insights.
- `spidown_list_items` — Filter scanned items by `tab` (`junk`, `ram`, `power`, `svc`, `apps`), safety `tier` (`ok`, `warn`, `bad`, `info`), or search query.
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

## Roadmap

`v0.1.0` establishes the read-only diagnostic engine, offline local console, combined script previewer, rollback snapshots, and read-only MCP server. Deeper Windows internals coverage and workflow automation are actively planned for upcoming milestones:

### v0.2 — Deep Windows Internals & AI Privacy
- [ ] **Provisioned Store Bloat Removal (`Remove-AppxProvisionedPackage -Online`):** Remove pre-staged Store packages at the OS image level so uninstalled consumer bloat does not come back for new local accounts or major Windows feature updates.
- [ ] **Expanded Services, Scheduled Tasks & Shell Startup Catalog:** Grow coverage from telemetry basics to **35–60+ optional Windows subsystems** (`RetailDemo`, biometric/sensor polling when unused, `Appraiser`/`DiskDiagnostic` background schedulers) plus Shell `StartupApproved\StartupFolder` `.lnk` verification.
- [ ] **Windows 11 AI, Recall & Edge Telemetry Pack:** Granular registry policy switches for Windows Recall snapshots, Edge Sidebar/Shopping/Copilot policies, Explorer lockscreen/Start promotional suggestions, and an optional full OneDrive uninstaller + File Explorer sidebar namespace cleanup.
- [ ] **TrustedInstaller / ACL Fallback Diagnostics:** Detect locked policy keys (such as Windows 11 Widgets `Dsh`) upfront and automatically select verified user-scoped / Appx remediation instead of failing with `UnauthorizedAccessException`.

### v0.3 — Profiles, Baseline Diffing & Accessibility
- [ ] **One-Click Tuning Profiles:** Curated presets (**Safe Minimal**, **Laptop Battery & Gaming**, **Strict Privacy**) that pre-check tailored items dynamically based on live hardware detection (`8 GB RAM` laptops vs desktop workstations).
- [ ] **Before/After System Snapshot Diffing:** Save baseline JSON scans (`Spidown_Snapshot_*.json`) to compare freed SSD gigabytes, idle RAM drop, and disabled boot tasks across Windows Updates.
- [ ] **WCAG 2.1 AA Completion:** Full modal/drawer keyboard focus trapping, `aria-live="polite"` savings/toast announcements, `aria-expanded` tree state attributes, and `prefers-reduced-motion` support (see [`ACCESSIBILITY.md`](ACCESSIBILITY.md)).

### v0.4 — Extensibility & Unattended Reporting
- [ ] **Headless CLI Export (`--scan-json`):** Run diagnostic sweeps without opening a browser window for IT audits and automated benchmarking.
- [ ] **Multi-Volume & Portable App Rules:** Scan secondary drives (`D:\`, `E:\`) for orphaned installers and allow community-maintained custom rule packs inside `backend/rules/`.

---

## Community & Standards

- [Technical Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md) — Collectors, orphan heuristic, localhost boundaries, and rollback pipeline
- [UI/UX System & API Contract (`docs/UI_UX_SYSTEM.md`)](docs/UI_UX_SYSTEM.md) — Visual tokens, `/api/*` endpoints, and `/mcp` JSON-RPC schema
- [Contributing Guide (`CONTRIBUTING.md`)](CONTRIBUTING.md) — Rule schemas, safety tier definitions, and local verification
- [Security Policy (`SECURITY.md`)](SECURITY.md) — Localhost threat model and responsible disclosure process
- [Accessibility Statement (`ACCESSIBILITY.md`)](ACCESSIBILITY.md) — WCAG commitment, supported environments, and barrier reporting
- [Code of Conduct (`CODE_OF_CONDUCT.md`)](CODE_OF_CONDUCT.md) · [MIT License (`LICENSE`)](LICENSE)

Pull requests improving Windows rules, accessibility, or diagnostics are welcome—please use our [Issue Templates](.github/ISSUE_TEMPLATE) and [Pull Request Checklist](.github/PULL_REQUEST_TEMPLATE.md).
