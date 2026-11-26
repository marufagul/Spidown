# Spidown Technical Architecture (Stack A)

This document explains **how Spidown works under the hood** — why it avoids compiled `.exe` trust friction, how it performs safe read-only diagnostics without Administrator rights, how it guarantees security on `127.0.0.1`, and how it executes and rolls back changes cleanly.

---

## 1. High-Level Data Flow (Stack A: Zero-Binary Local Web Engine)

```
+-----------------------------------------------------------------------------------+
|                      1. ENTRYPOINT (Zero-Binary Bootstrap)                        |
|   User runs `Spidown.bat` or `irm https://.../spidown.ps1 | iex` (Standard User)  |
|   • Checks local Python 3.x / PowerShell 5.1+ availability                        |
|   • Generates a random 256-bit CSRF session token ($SESSION_TOKEN)                |
|   • Binds an HTTP server strictly to 127.0.0.1:<ephemeral_free_port>              |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                 2. READ-ONLY DIAGNOSTIC ENGINE (No UAC Needed)                    |
|   Runs local collectors & correlates against `rules/knowledge_base.json`:         |
|   [Collector A] System Pulse    -> Win32_OS, RAM, Pagefile, Disk, PowerCfg        |
|   [Collector B] Process Tree    -> Parent -> Child RAM grouping (WMI Win32_Process)|
|   [Collector C] Orphan Hunter   -> ProgramFiles/AppData vs Uninstall Registry     |
|   [Collector D] Cache Measurer  -> Chrome Profiles, npm/uv/pip, Temp, WU          |
|   [Collector E] Svc/Task/Appx   -> Services, StartupApproved, Tasks, AppxPackages |
|   • Outputs unified JSON payload (`scan_result.json`) matching UI `ITEMS` schema  |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|              3. BORDERLESS LOCAL WEB DASHBOARD (--app Window)                     |
|   Launches `msedge.exe --app=http://127.0.0.1:<port>/?token=...` (or Chrome)      |
|   • Pure single-page UI (HTML/CSS/JS) — zero external telemetry or cloud calls    |
|   • Live Savings Simulator recalculates Disk GB / RAM MB / Tasks on every click   |
|   • Command Inspector Drawer previews exact `cmd` and `rev` before execution      |
+-----------------------------------------+-----------------------------------------+
                                          | User clicks "Apply Changes"
                                          v
+-----------------------------------------------------------------------------------+
|               4. EPHEMERAL ELEVATED EXECUTOR & ROLLBACK ENGINE                    |
|   • Validates CSRF token + checks against Hard-Protected Allowlist (`bad` tier)   |
|   • Snapshots pre-change values -> writes `Revert_Changes_<DATE>.ps1`             |
|   • Compiles user-approved actions into `Spidown_Apply_<DATE>.ps1`                |
|   • Prompts UAC once ONLY for the verified batch script (or runs non-admin tasks) |
|   • Creates Restore Point (`Checkpoint-Computer`) -> Applies -> Streams logs      |
+-----------------------------------------------------------------------------------+
```

---

## 2. Why "Stack A" Beats Compiled Debloaters

| Engineering Concern | Compiled `.exe` (PyInstaller / C#) | Spidown Stack A (`127.0.0.1` + Plain-Text Scripts) |
| :--- | :--- | :--- |
| **Antivirus False Positives** | PyInstaller bundles routinely trigger Windows Defender (`Trojan/Wacatac`) heuristics. | **Zero packed binaries.** Every line of PowerShell, Python, and HTML is plain text on disk. |
| **Windows SmartScreen** | Unsigned `.exe` shows scary *"Windows protected your PC"* popups unless paying ~$250/yr for a signing cert. | Runs natively via Windows' built-in Edge/Chrome `--app` mode + local PowerShell/Python. |
| **Privilege Separation** | Often demands Admin UAC immediately on launch before showing anything. | **Analysis runs unprivileged (Read-Only).** UAC is only requested at the final *Apply* step if system-level changes were selected. |
| **Auditability** | Users cannot inspect compiled machine code before clicking buttons. | Every button maps 1:1 to a plain-text `cmd` string inspectable in the UI Drawer prior to execution. |

---

## 3. Deep Dive: How Each Diagnostic Collector Works

### A. Parent → Child RAM Attribution (`Collector B`)
Standard Windows Task Manager lists flat process names, hiding the root cause when a host process spawns multiple invisible WebView2 renderers.

Spidown queries `Win32_Process` once (`ProcessId`, `ParentProcessId`, `Name`, `CommandLine`, `WorkingSetSize`):
1. Builds an in-memory tree mapping every `ParentProcessId` → child processes.
2. Aggregates `WorkingSet64` RAM across the entire process family (for example, `SearchHost.exe` + its `msedgewebview2.exe` child renderers grouped under one expandable parent row).
3. Matches each process group against `rules/process_rules.json` to attach:
   - Safety Tier (`ok`, `warn`, or `bad` locked)
   - Plain-English `what` and `why`
   - Exact disable command (`cmd`) and restore command (`rev`)

### B. Abandoned Leftover & Orphan Heuristic (`Collector C`)
When software is uninstalled on Windows, installers frequently leave gigabytes behind in `Program Files`, `ProgramData`, and `AppData`.

Spidown detects orphans safely without guessing:
1. **Build Live Ownership Index:** Collects all currently registered applications from:
   - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
   - `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
   - `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
   - `Get-AppxPackage` (Store apps)
   - Active `Win32_Service` binary paths
2. **Cross-Reference Non-OS Folders:** Scans top-level vendor folders inside `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData\Local`, and `AppData\Roaming`.
3. **False-Positive Safeguards:**
   - **Never flags OS / Shared Runtimes** (`Microsoft`, `Windows Kits`, `dotnet`, `Common Files`, `NVIDIA`, `Intel`, `AMD`).
   - **Checks for License / User Data Risk:** If an orphan folder contains `.lic`, `.sqlite`, or `.db` files, it is automatically downgraded from `Safe` to `Caution` with an explicit warning.
   - **Recycle Bin by Default:** File/folder deletions invoke `[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(..., 'OnlyErrorDialogs', 'SendToRecycleBin')` so deleted leftovers stay recoverable for 30 days.

### C. Multi-Profile Browser & Developer Cache Scanner (`Collector D`)
Instead of checking only `Default\Cache`, Spidown enumerates **every** browser profile directory (`Default`, `Profile 1..N`) for Chrome, Edge, Brave, and Opera GX, measuring:
- `Cache`, `Code Cache`, `GPUCache`, `DawnWebGPUCache`, `Service Worker\CacheStorage`
- Developer caches (`npm-cache`, `pip\cache`, `uv\cache`, `Yarn`, `node-gyp`, `electron\Cache`, `antigravity-updater`)
- **Open-Process Guard:** Detects if `chrome.exe`, `msedge.exe`, or `opera.exe` is currently running before execution and warns/skips locked files cleanly without crashing.

### D. Startup, Services & Scheduled Tasks Auditor (`Collector E`)
- **Startup Keys:** Reads `HKCU`/`HKLM\...\Run` alongside `StartupApproved\Run` binary flags (`0x02`/`0x06` = Enabled, `0x03`/`0x07` = Disabled) AND verifies whether the target `.exe` still exists on disk. Missing executables are automatically flagged as **`Orphaned Startup Key (Safe)`**.
- **Scheduled Tasks:** Queries `Get-ScheduledTask` for active (`Ready`) telemetry/updater tasks (`CompatTelRunner`, `Consolidator`, `SoftLanding`, `NvTmRep_CrashReport*`, browser background updaters).
- **Hard-Locked Allowlist (`tier: "bad", locked: true`):** Even if someone tampers with UI state in DevTools, the backend executor strictly rejects modifying any protected identifier (`WinDefend`, `Spooler`, `WlanSvc`, `bthserv`, `Audiosrv`, `EdgeWebView2`, `wuauserv` permanent disable).

---

## 4. Localhost Security & CSRF Protection

Because Spidown hosts an HTTP API on `127.0.0.1` that can trigger administrative PowerShell actions, security against malicious websites or local scripts is mandatory:

1. **Loopback Only:** Socket binds exclusively to `127.0.0.1` on a random ephemeral OS-assigned port (never `0.0.0.0`).
2. **256-Bit Session Bearer Token:** At startup, the backend generates `secrets.token_urlsafe(32)` and passes it in the launch URL / in-memory template. Every `/api/*` endpoint requires header `X-Spidown-Token: <token>`.
3. **Strict Host Header Check:** Rejects any HTTP request whose `Host` header is not `127.0.0.1:<port>` (prevents DNS rebinding attacks).
4. **No Arbitrary Shell Execution Endpoint:** `/api/preview` and `/api/apply` **never** accept raw shell strings from the browser! The browser sends only an array of item IDs + confirmation flags (e.g., `{"ids": ["b_chrome", "svc_diagtrack"], "gpo_lock": true}`). The backend looks up the verified, allowlisted command templates from its own `rules` engine, generates the complete PowerShell scripts locally for preview (`POST /api/preview`) or execution (`POST /api/apply`), and records per-item outcomes into `Spidown_Status_*.json`.

---

## 5. Safe Execution & Automatic Rollback Pipeline

When the user clicks **Create Restore Point & Apply**:

1. **Pre-Flight State Snapshot:** Before any mutation, the backend queries current service `StartType`, task `State`, and registry values for every selected ID, writing an atomic rollback file (`Revert_Changes_YYYYMMDD_HHMMSS.ps1`) to the user's Desktop/Spidown logs folder.
2. **System Restore Point:** Runs `Checkpoint-Computer -Description "Before_Spidown_YYYYMMDD" -RestorePointType "MODIFY_SETTINGS"` (enabling System Restore temporarily if disabled, or reporting clearly if Windows' 24-hour restore-point cooldown applies).
3. **Single-Prompt Elevation:** Writes the approved actions into a temporary script and invokes `Start-Process powershell -Verb RunAs` once—avoiding multiple UAC popups.
4. **Live Progress Streaming:** Step states (`1. Snapshot`, `2. Restore Point`, `3. Apply`, `4. Save Revert`) stream back to the modal in real time.

---

## 6. Planned Repository Structure

```text
Spidown/
├── README.md                       # Project overview, market comparison & safety philosophy
├── Spidown.bat                     # Double-click launcher (no Admin needed to scan!)
├── Spidown.ps1                     # PowerShell entrypoint & fallback bootstrap
├── backend/
│   ├── server.py                   # Ephemeral 127.0.0.1 HTTP server + CSRF token + API & /mcp
│   ├── mcp_server.py               # Read-only MCP Streamable HTTP JSON-RPC 2.0 handler
│   ├── scanner.py                  # Read-only Windows analyzer (Disk, RAM, Orphans, Tasks)
│   ├── executor.py                 # Allowlist validator, Full Script Preview, Restore Point & Revert
│   └── rules/
│       ├── junk_rules.json         # Browser, dev, system, and orphan detection patterns
│       ├── process_rules.json      # Parent -> Child RAM bloat definitions
│       ├── service_rules.json      # Services, Tasks, Startup/Tweaks rules + Protected allowlist
│       └── appx_rules.json         # Store bloat metadata + WinGet restore IDs
├── ui/
│   └── index.html                  # Production Single-Page Dashboard (connected to /api/scan)
└── docs/
    ├── ARCHITECTURE.md             # This technical specification
    └── UI_UX_SYSTEM.md             # Design system, API contract & safety tier specs
```
