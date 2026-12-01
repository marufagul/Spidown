# Spidown Technical Architecture

This document covers **how Spidown works under the hood** — why it avoids compiled `.exe` trust friction, how it performs unprivileged read-only diagnostics, how localhost HTTP and MCP security boundaries work, and how changes are previewed, applied, and rolled back.

---

## 1. Execution & Data Flow

```text
+-----------------------------------------------------------------------------------+
|                        1. ENTRYPOINT (Zero-Binary Launch)                         |
|   Launch `Spidown.bat` or `Spidown.ps1` as a standard non-admin user             |
|   - Detects local Python 3.10+ and Windows PowerShell 5.1+                        |
|   - Generates separate 256-bit SESSION_TOKEN (UI/API) and MCP_TOKEN (/mcp)        |
|   - Binds ThreadingHTTPServer strictly to 127.0.0.1:<ephemeral_port>              |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                  2. READ-ONLY DIAGNOSTIC ENGINE (No UAC Needed)                   |
|   Collects live machine state and matches `backend/rules/*.json`:                 |
|   [Collector A] System Pulse    -> Win32_OS, RAM, Pagefile, Disk, PowerCfg        |
|   [Collector B] Process Tree    -> Parent -> Child RAM grouping (Win32_Process)   |
|   [Collector C] Orphan Hunter   -> ProgramFiles/AppData vs Uninstall/Appx/Services|
|   [Collector D] Cache Measurer  -> Browser profiles, Dev caches, System caches    |
|   [Collector E] Svc/Task/Appx   -> Services, StartupApproved, Tasks, Store apps   |
|   [Collector F] Hardware & GPU  -> Battery XML, powercfg S0/S3, GPU D-states       |
|   - Returns live in-memory payload over GET /api/scan (stripping action_map)      |
+-----------------------------------------+-----------------------------------------+
                                          |
                     +--------------------+--------------------+
                     v                                         v
+--------------------------------------+   +----------------------------------------+
|  3A. LOCAL WEB CONSOLE (--app Mode)  |   |  3B. READ-ONLY MCP ENDPOINT (/mcp)     |
|  Launches Edge/Chrome --app window   |   |  Streamable HTTP JSON-RPC 2.0 server   |
|  - 100% offline UI + inline SVGs     |   |  - Allows AI agents to query findings, |
|  - Live impact counters + Hide IP    |   |    RAM trees, and command explanations   |
|  - Full Script Preview (POST preview)|   |  - Zero write/execute tools exposed    |
+--------------------+-----------------+   +----------------------------------------+
                     | User confirms "Apply"
                     v
+-----------------------------------------------------------------------------------+
|                4. SINGLE-ELEVATION EXECUTOR & ROLLBACK PIPELINE                   |
|   - Validates X-Spidown-Token & strips locked (`bad`) / telemetry (`info`) IDs    |
|   - Snapshots prior Service StartTypes & Power Scheme GUID -> Revert_Changes.ps1  |
|   - Creates Windows System Restore Point (`Before_Spidown_YYYYMMDD`)              |
|   - Prompts UAC once ONLY if selected changes require Admin elevation             |
|   - Streams per-item outcomes (`ok` / `skipped` / `error`) via Spidown_Status JSON|
+-----------------------------------------------------------------------------------+
```

---

## 2. Why Spidown Avoids Compiled Binaries

| Engineering Concern | Compiled `.exe` (PyInstaller / C#) | Plain-Text Python + PowerShell Engine |
| :--- | :--- | :--- |
| **Antivirus False Positives** | PyInstaller bundles routinely trigger Windows Defender (`Trojan/Wacatac`) heuristics when touching registry or services. | **Zero packed executables.** Every line of Python, PowerShell, HTML, and JSON rules sits readable on disk. |
| **Windows SmartScreen** | Unsigned `.exe` files show SmartScreen warnings unless signed with a paid Code Signing Certificate. | Uses built-in Edge/Chrome `--app` mode paired with native PowerShell 5.1 and Python stdlib. |
| **Least Privilege Separation** | Many GUIs ask for Admin UAC immediately at startup before scanning anything. | **Analysis runs completely unprivileged.** Elevation is requested once at Apply time, and only if Admin-scoped items are checked. |
| **End-to-End Auditability** | Users cannot verify compiled machine code before clicking system buttons. | Users inspect individual `cmd`/`rev` snippets or audit the entire combined batch script (`POST /api/preview`) prior to execution. |

---

## 3. Diagnostic Collectors

### A. Parent -> Child RAM Attribution (`Collector B`)
Windows Task Manager displays flat process rows, obscuring why a host like `SearchHost.exe` multiplies background WebView2 consumption.

Spidown queries `Win32_Process` (`ProcessId`, `ParentProcessId`, `Name`, `ExecutablePath`, `WorkingSetSize`):
1. Builds an in-memory parent-to-child process graph and aggregates `WorkingSetSize` RAM across the family tree (`rules/process_rules.json`).
2. Captures the top remaining user-space process families into read-only **Active App Telemetry** (`tier: "info", locked: true`) so browsers and IDEs remain visible in the RAM tab without risking accidental kills.

### B. Abandoned Leftover & Orphan Heuristic (`Collector C`)
When installers remove software on Windows, gigabytes frequently remain orphaned in `Program Files`, `ProgramData`, or `AppData`:
1. **Builds Live Ownership Index:** Aggregates identifiers and install directories from 64-bit/32-bit/User `Uninstall` registry keys, installed Appx packages, active `Win32_Service` binary paths, logon `Run` keys, running processes, and `PATH`.
2. **Safety Exclusions:** Shared OS and hardware vendor directories (`Microsoft`, `Windows Kits`, `dotnet`, `NVIDIA`, `Intel`, `AMD`, `HP`, `Lenovo`, `Dell`, etc.) are explicitly protected in `backend/rules/junk_rules.json`.
3. **Sensitive File Downgrade:** If a candidate folder contains `.lic`, `.sqlite`, `.db`, or `.kdbx` files (or resides in system directories), Spidown automatically downgrades it from `Safe` (`ok`) to `Caution` (`warn`).
4. **30-Day Recovery Default:** Orphan deletions use `[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(..., 'OnlyErrorDialogs', 'SendToRecycleBin')`.

### C. Multi-Profile Browser, Dev & System Caches (`Collector D`)
- **Browsers:** Enumerates all profile folders (`Default`, `Profile 1..N`) across Chrome, Edge, Opera, Opera GX, Brave, and Firefox (`Cache`, `Code Cache`, `GPUCache`, `DawnWebGPUCache`, `Service Worker\CacheStorage`), reporting whether the browser executable is currently open so locked handles skip cleanly.
- **Developer Caches:** Measures regenerable archives across `npm`, `pip`, `uv`, `Yarn`, `pnpm`, `node-gyp`, `Electron`, `Playwright`, `Cargo`, `Gradle`, and `Go`.
- **System Caches:** Covers `User %TEMP%` & `C:\Windows\Temp` (7+ days old), `DirectX Shader Cache`, Explorer `thumbcache_*.db` (strictly filtered by filename prefix), `Windows Error Reporting (WER)`, `EdgeUpdate\Download`, `Delivery Optimization Cache`, `NVIDIA Downloader`, `SoftwareDistribution\Download`, and `Package Cache`.

### D. Services, Tasks, Windows Update Lockdown & Allowlist Enforcement (`Collector E`)
- **Startup Verifier:** Cross-references `HKCU`/`HKLM\...\Run` with `StartupApproved\Run` binary flags (`0x02`/`0x06` Enabled vs `0x03`/`0x07` Disabled) and checks executable paths on disk to flag orphaned broken keys automatically.
- **Windows Update Controls (`upd_stop_reboots`, `upd_disable_perm`):** Reads `wuauserv`, `UsoSvc`, and `WaaSMedicSvc` `Start` registry DWORDs alongside `WindowsUpdate` policies and scheduled tasks (`WindowsUpdate`, `UpdateOrchestrator`, `WaaSMedic`), offering either a reboot/driver-overwrite policy block or complete persistent service + task + policy lockdown with exact `Start`-value snapshot rollback.
- **Hard-Locked Allowlist (`tier: "bad", locked: true`):** Core OS dependencies (`WinDefend`, `Spooler`, `WlanSvc`, `bthserv`, `Audiosrv`, `EdgeWebView2`) are rejected server-side inside `filter_approved_actions()`.
- **Store Apps & Optional De-Provisioning (`appx_rules.json`):** Matches 60+ curated preinstalled/OEM packages and dynamically surfaces other removable non-framework Store apps (`Get-AppxPackage` + `Get-StartApps`) while excluding Store, WinGet, Codecs, VCLibs/WinAppRuntime, GPU/Audio control panels, and productivity essentials (`protected_prefixes`). When `deprovision_appx` is enabled, `executor.py` pairs `Remove-AppxPackage -AllUsers` with `Remove-AppxProvisionedPackage -Online`.

---

## 4. Localhost Security & Read-Only MCP Separation

1. **Loopback Interface Only:** Binds exclusively to `127.0.0.1` on an OS-assigned ephemeral port (`server.server_address[1]`).
2. **Separate Ephemeral Tokens:** `SESSION_TOKEN` (`secrets.token_urlsafe(32)`) gates all `/api/*` dashboard routes via `X-Spidown-Token`, while `MCP_TOKEN` (`secrets.token_urlsafe(24)`) gates `/mcp`.
3. **Strict Host Header Validation:** Requests whose `Host` header is outside `("127.0.0.1", "localhost")` fail immediately with HTTP `403`.
4. **No Arbitrary Shell Execution:** `/api/preview` and `/api/apply` accept only item IDs + confirmation booleans. `build_scripts(...)` resolves every PowerShell template exclusively from server-side scan state.
5. **Read-Only MCP Protocol (`backend/mcp_server.py`):** Exposes `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, and `resources/read` with zero write/execute tools.

---

## 5. Execution & Rollback Pipeline

1. **Pre-Execution Preview:** `POST /api/preview` invokes `build_scripts(...)` in memory so the user can inspect the exact `Spidown_Apply_<TS>.ps1` and `Revert_Changes_<TS>.ps1` without writing anything to disk.
2. **State Preservation & Restore Point:** At Apply time, `ApplyManager` writes `Spidown_Apply_<TS>.ps1` and `Revert_Changes_<TS>.ps1` (capturing prior service `StartupType` and active `powercfg` GUID) inside `Spidown\logs\`, creates `Before_Spidown_<DATE>` via `Checkpoint-Computer`, elevates once if `needs_admin` is true, and records per-item status into `Spidown_Status_<TS>.json`.

---

## 6. Repository Structure

```text
Spidown/
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md    # Safety, plain-text audit & rollback PR checklist
│   └── ISSUE_TEMPLATE/             # Bug, feature, rule & config YAML issue forms
├── ACCESSIBILITY.md                # WCAG 2.1 AA commitment, tested ATs & known gaps
├── CODE_OF_CONDUCT.md              # Contributor Covenant v2.1
├── CONTRIBUTING.md                 # Development rules, rule schema guide & PR verification
├── LICENSE                         # MIT License
├── README.md                       # Overview, quick start, MCP docs & multi-phase roadmap
├── SECURITY.md                     # Threat model, localhost boundaries & reporting policy
├── Spidown.bat                     # Double-click Windows launcher (no UAC required to scan)
├── Spidown.ps1                     # PowerShell launcher fallback
├── backend/
│   ├── server.py                   # Ephemeral 127.0.0.1 HTTP bridge, CSRF gates & /mcp router
│   ├── mcp_server.py               # Read-only MCP Streamable HTTP JSON-RPC 2.0 (6 tools)
│   ├── power_hardware.py           # Battery XML, S0/S3 powercfg, hidden indexes, GPU & Edge guard
│   ├── scanner.py                  # Parallel Windows collectors & rule correlation
│   ├── executor.py                 # Shared script builder, allowlist guard & rollback engine
│   └── rules/
│       ├── junk_rules.json         # Browser, dev, system cache & vendor protection rules
│       ├── process_rules.json      # Parent -> Child RAM bloat rules
│       ├── service_rules.json      # Services, tasks, registry/UI tweaks & protected allowlist
│       ├── power_rules.json          # Power subgroup GUID mappings & alt browser detector rules
│       └── appx_rules.json         # Consumer Store package metadata & WinGet restore IDs
├── ui/
│   └── index.html                  # Offline-capable single-page dashboard
└── docs/
    ├── ARCHITECTURE.md             # System architecture specification
    └── UI_UX_SYSTEM.md             # Visual system & JSON API contract
```
