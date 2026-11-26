# Spidown — Diagnostic-First Windows Analyzer & Safe Debloater

<div align="center">

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D6?logo=windows&logoColor=white)](#)
[![Architecture](https://img.shields.io/badge/Architecture-Local%20Web%20UI%20%2B%20Plain--Text%20Engine-3b82f6)](#2-ui--ux-frameworks--design-tools)
[![Safety](https://img.shields.io/badge/Safety-Read--Only%20Scan%20%E2%80%A2%20Restore%20Point%20%E2%80%A2%20Undo-22c55e)](#3-safety-architecture-how-users-trust-it-100)
[![Antivirus](https://img.shields.io/badge/False%20Positives-Zero%20(No%20Packed%20EXE)-brightgreen)](#2-ui--ux-frameworks--design-tools)

**Analyze first. Measure exact Disk, RAM & Startup impact on *your* machine. Preview every command in plain sight. Clean safely with automatic Restore Points and one-click rollback.**

[Why Spidown](#why-spidown) • [Market Comparison](#1-market-research-what-exists-today--where-the-gap-is) • [UI & UX Architecture](#2-ui--ux-frameworks--design-tools) • [Safety Pillars](#3-safety-architecture-how-users-trust-it-100) • [Dashboard Layout](#4-ui-layout-5-focused-views) • [Technical Spec](docs/ARCHITECTURE.md)

</div>

---

## Why Spidown?

Most Windows debloaters operate **blindly**: they hand you a static checklist of generic tweaks without ever measuring what is actually slowing down *your* specific PC. Worse, many ship as opaque compiled `.exe` binaries that trigger Windows Defender false positives—or blindly delete shared dependencies like `EdgeWebView2` or `Print Spooler`, breaking everyday apps.

**Spidown flips the model to Diagnostic-First:**
1. **Scan first (100% Read-Only, zero changes made).**
2. **Attribute real numbers** to every problem on *your* machine: exact MB of RAM eaten by hidden child process trees (`SearchHost` -> `msedgewebview2`), exact GB of dead leftovers left behind by uninstalled apps (`AppData\Local`), and exact startup/Task Scheduler bloat.
3. **Simulate savings & preview full scripts** before touching anything, inspect every PowerShell command + revert command side-by-side, create an automatic Windows Restore Point, and generate a tailored `Revert_Changes.ps1` rollback script.

---

## 1. Market Research: What Exists Today & Where the Gap Is

There are four major open-source Windows debloat tools on GitHub today. Each solves part of the problem, yet **none** provide live, per-machine diagnostic attribution before execution:

| Tool | Interface | How It Works | The Gap (What It Lacks) |
| :--- | :--- | :--- | :--- |
| **WinUtil** *(Chris Titus Tech)* | PowerShell WinForms GUI / EXE | Static list of WinGet app installers + "Essential/Advanced" checkboxes (`irm christitus.com/win \| iex`). | **Blind Execution:** Doesn't scan your PC first. Doesn't show which specific process/app is wasting *your* RAM or disk, and has no abandoned leftover scanner. |
| **Win11Debloat** *(Raphire)* | PowerShell Terminal / Prompt | Removes a static predefined list of Microsoft Store apps and toggles registry privacy keys. | **No Live Telemetry / Impact View:** Doesn't measure MB of RAM saved or GB of cache freed on your specific system. |
| **Bloatynosy** *(BuiltbyBel)* | C# WinForms/WPF App | Assistant-style checklist scanning for Windows AI/Copilot/privacy tweaks. | **Compiled Binary Trust Friction:** Triggers Windows SmartScreen warnings if unsigned; doesn't deeply audit abandoned `Program Files` / `AppData` leftovers or Chrome/dev caches. |
| **Winhance** *(memstechtips)* | PowerShell GUI | Conservative, family-safe switches to avoid breaking Windows Update or Store. | **No Deep Resource Attribution:** Doesn't map `SearchHost` → `EdgeWebView2` RAM trees or cross-reference abandoned `AppData`/`Program Files` leftovers. |
| **Spidown** *(This Project)* | Local Web Dashboard + Plain-Text Engine (`Stack A`) | **Scans first**, measures real Disk/RAM/Startup weight, hunts orphaned leftovers, simulates savings live, previews full scripts, then executes transparent PowerShell with Restore Point + `Revert_Changes.ps1`. | *Designed specifically to close every gap above with 100% plain-text auditability.* |

### Spidown's Differentiator ("Diagnostic-First Debloating")

Instead of blindly showing generic checkboxes, Spidown follows a **3-Stage Diagnostic Workflow**:

1. **Scan First (100% Read-Only, No Admin Needed):** Inspects the exact PC and measures real numbers:
   - **RAM Attribution:** Groups hidden child processes (`SearchHost` spawning `msedgewebview2` child renderers, `IGCC` + `IGCCTray`), plus read-only visibility into active heavy process families.
   - **Disk & Abandoned Leftover Scanner:** Cross-references `Program Files`, `ProgramData`, and `AppData` against the Uninstall Registry to expose unowned leftover folders, multi-profile browser & dev caches, thumbnail caches, Delivery Optimization cache, and Windows Update payloads.
   - **Startup & Scheduled Task Impact:** Verifies `Run` + `StartupApproved` flags and disk paths to separate orphaned keys, updaters, and telemetry tasks (`CompatTelRunner`, `SoftLanding`, browser background updaters).
2. **Live Simulator & Full Script Preview:** Selecting items updates live Disk/RAM/Task totals, and **Preview Full Script** lets you audit the exact combined Apply and Revert PowerShell scripts before any elevation occurs.
3. **Explain Every Item in Plain English:** Clicking any row opens the Command Inspector Drawer showing *What it is*, *Why it's safe/unsafe to remove*, the *Exact PowerShell command*, and its *Exact Revert command*.

---

## 2. UI & UX Frameworks & Design Tools

To make Spidown look like a polished native utility **and** completely avoid antivirus false positives (which plague unsigned Python/PyInstaller `.exe` files whenever they touch the Windows Registry or Services), we evaluated every modern desktop stack:

### UI Framework Comparison

| Option | Look & Feel | Binary Size & Speed | Antivirus / SmartScreen Risk | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **Option 1 (Chosen — Stack A): Local Web Dashboard + PowerShell/Python Engine** *(Runs locally on `127.0.0.1`, opens in sleek borderless `--app` window)* | **High Precision** (Clean dark/light native instrumentation, crisp tabular telemetry, dark/light theme switch) | `< 1 MB` pure source code! Zero heavy runtime. | **ZERO False Positives!** No `.exe` wrapper/packer needed—100% plain-text auditable code on GitHub! | **Best for Maximum Trust & Clarity** |
| **Option 2: Tauri v2** *(Rust + React/Tailwind)* | **Modern Web Native** (`EdgeWebView2`) | `~10–15 MB` native installer, ultra-low RAM. | **Medium:** Unsigned `.exe` triggers Windows SmartScreen warnings unless signed with an expensive Code Signing Certificate ($200+/yr) or distributed via MS Store/WinGet. | Great later if publishing signed releases |
| **Option 3: C# .NET + `WPF-UI`** *(or WinUI 3)* | **Native Windows Fluent** | `~15–60 MB`, direct native Win32/Registry APIs. | **Medium:** Same SmartScreen friction unless code-signed. | Best if building a pure C# native app |
| **Option 4: Python `PySide6` + `QFluentWidgets`** | **Qt Fluent Widgets** | `~80–120 MB` when packaged. | **High:** PyInstaller `.exe` bundles routinely trigger false-positive Defender heuristics (`Trojan/Wacatac`). | Avoid packaging as PyInstaller EXE |

### Design & Quick-Start Tooling
- **Double-Click Launch:** Run `Spidown.bat` or `Spidown.ps1` (Standard User — no UAC prompt just to inspect your PC).
- **Dashboard Architecture:** Pure single-page local web console (`ui/index.html`) paired with the Python/PowerShell backend (`backend/`), featuring live SVG Health gauges, Lucide vector icons, Full Script Preview (`POST /api/preview`), and per-item execution logging.

---

## 3. Safety Architecture: How Users Trust It 100%

Users are rightfully cautious of debloaters because aggressive tweaks can break Windows Update, Wi-Fi, Audio, or Printing. Spidown enforces **6 non-negotiable safety pillars**:

1. **Zero-Touch Read-Only Scanner:** Running Spidown initially **makes zero changes** and requires **no Administrator prompt** just to analyze your system.
2. **3-Tier Safety Coding + Hard-Locked Protected Allowlist:**
   - **Safe (Green):** Caches, orphaned leftovers, dead startup keys, `DiagTrack`, `SoftLanding`, unused `Xbox`/Store bloat.
   - **Caution (Amber — Review First):** `WSearch` *(warns: "Safe if you use Everything Search; keep if you rely on Start-menu/Outlook indexing")*, `Package Cache` *(warns about MSI Repair impact)*, `OneDrive`, `Hibernation`, `Power Plan`.
   - **Protected (Red — Hard-Locked, Never Editable):** `Print Spooler`, `Windows Defender (WinDefend)`, `WLAN AutoConfig`, `Bluetooth Support (bthserv)`, `Windows Audio (Audiosrv)`, `EdgeWebView2 Runtime` *(explains why breaking them bricks core OS features)*.
3. **Command Inspector & Full Script Preview:** Click any row to inspect the exact plain-text PowerShell command (`cmd`) and revert command (`rev`), or click **Preview Script** to audit the complete combined Apply and Revert scripts before execution.
4. **Automatic System Restore Point:** Automatically creates `Before_Spidown_YYYYMMDD` via `Checkpoint-Computer` before modifying any service or registry key.
5. **Auto-Generated `Revert_Changes.ps1`:** Snapshots the *exact prior state* of every modified service, task, and registry key into a portable one-click rollback script (plus uses Recycle Bin by default for file deletions for a 30-day safety net).
6. **Transparent GitHub Hygiene:** 100% plain-text auditable scripts, clean JSON rule schemas, GitHub Actions CI validation, and clear documentation explaining *how* every detection heuristic works.

---

## 4. UI Layout (5 Focused Views)

Live diagnostic interface implemented in [`ui/index.html`](ui/index.html):

1. **System Pulse (Overview):** Health Score ring gauge, C: Free/Used bar, RAM Pressure meter (Physical vs Pagefile + top active consumer), Uptime & Power Plan card, and 4 clickable live diagnostic findings.
2. **Junk & Abandoned Leftovers:** Categorized into **Orphans** *(no matching Uninstall entry)*, **Browser Caches** *(multi-profile Chrome/Edge/Brave/Opera/Firefox)*, **Dev Caches** *(`npm`, `pip`, `uv`, `pnpm`, `Yarn`, `Cargo`, `Gradle`)*, and **System** *(Temp 7+ days, Thumbnails, Shader Cache, Delivery Optimization, `SoftwareDistribution`, `Package Cache`)*.
3. **RAM & Background Hogs:** Parent -> Child attribution for disableable background bloat, plus a collapsible read-only **Live Heavy Process Families** view to audit total active RAM usage safely.
4. **Services, Startup & Task Scheduler:** Filterable switches for Telemetry, Search, Xbox, Third-party Updaters, Startup items (`Run` + `StartupApproved` + missing executable checks), System/UI/Power tweaks, and the hard-locked Protected Allowlist.
5. **Store & System Apps:** Visual grid of Appx packages measured on disk + permanent **Group Policy lock** (`DisableWindowsConsumerFeatures`) to stop Windows Updates from reinstalling them.

---

## Documentation & Project Files

- **[Deep Technical Architecture (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)** — How Stack A's read-only scanner, parent-child process attribution, orphan detection heuristic, ephemeral `127.0.0.1` CSRF bridge, full script preview, and safe execution pipeline work under the hood.
- **[UI/UX Design System (`docs/UI_UX_SYSTEM.md`)](docs/UI_UX_SYSTEM.md)** — Design tokens, Precision System Console layout, full script preview workflow, and JSON API schema.
- **[Live Production Dashboard (`ui/index.html`)](ui/index.html)** — Zero-dependency single-page interface hydrated dynamically from `/api/scan`.
