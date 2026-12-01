<div align="center">

# Spidown

**Measure your Windows PC before changing a single byte.**  
*Zero binaries. Zero blind presets. Full PowerShell preview and automatic rollback.*

[![Windows 10 / 11](https://img.shields.io/badge/Windows-10%20%7C%2011-1d6de8?style=flat-square&logo=windows&logoColor=white)](#quick-start)
[![Python 3.10+ Stdlib](https://img.shields.io/badge/Dependencies-Zero%20pip%20packages-1f6feb?style=flat-square)](#requirements)
[![Plain Text Auditable](https://img.shields.io/badge/Binaries-Zero%20EXE%20wrappers-24c878?style=flat-square)](#safety-and-privilege-model)
[![Read-Only MCP](https://img.shields.io/badge/MCP-6%20Read--Only%20Tools-3b89ff?style=flat-square)](#built-in-read-only-mcp-server)
[![AI Ready: llms.txt](https://img.shields.io/badge/AI%20Agents-llms.txt%20%2B%20server.json-0ea5e9?style=flat-square)](llms.txt)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](LICENSE)

[Project Page](https://marufagul.github.io/Spidown/) · [Quick Start](#quick-start) · [Screenshots](#screenshots) · [How It Works](#how-it-works) · [What It Analyzes](#what-it-analyzes) · [Privileges & Safety](#safety-and-privilege-model) · [MCP Server](#built-in-read-only-mcp-server) · [Roadmap](#roadmap)

<br>

<img src="docs/images/power-hidden-console.png" alt="Spidown Graphite Instrumentation Console showing Power, Modern Standby S0, Battery Health, and Dual-GPU D3 0W telemetry" width="100%">

</div>

---

Most Windows debloaters hand you a blind wall of checkboxes without ever looking at *your* hardware, power profile, or running processes—or distribute opaque compiled `.exe` binaries that hide what scripts actually run.

**Spidown** *(spelled `S-p-i-d-o-w-n`, unrelated to Linux hard-drive `spindown` scripts)* **flips the model to diagnostic-first transparency:** it boots locally as a standard user with **zero UAC prompts**, builds a live hardware/disk/memory/power map of your machine, lets you inspect every single PowerShell command before execution, and records reversible rollback scripts alongside a System Restore Point.

> [!NOTE]
> **No Administrator rights needed to scan or inspect.** Reading battery wear XML, Modern Standby `S0`/`S3` sleep states, zero-wake dual-GPU `D0`/`D3` states, orphan directories, process trees, and hosting the `/mcp` endpoint all run completely unprivileged. UAC elevation is requested **only if you explicitly apply** system-wide `HKLM`, service, or power-policy tweaks.

---

## How It Works

```mermaid
flowchart LR
    A["1. Spidown.bat (Standard User)"] --> B["2. Read-Only Sweep (Disk, RAM, GPU, Power)"]
    B --> C["3. Local Console on 127.0.0.1 + /mcp"]
    C --> D["4. Preview Combined Apply & Revert PS1"]
    D -->|"Approved IDs Only"| E["5. Restore Point + Single UAC + Rollback Script"]
```

1. **Launches safely on loopback (`127.0.0.1`):** Pure Python stdlib server bound to an ephemeral port with a 256-bit CSRF token, auto-opening Edge, Chrome, Brave, Vivaldi, or Opera in borderless `--app` mode with zero external CDNs.
2. **Collects live telemetry concurrently:** Combines filesystem orphan cross-referencing, parent-to-child process trees (`Win32_Process`), Modern Standby / lid-close policies, battery XML wear stats, and `DEVPKEY_Device_PowerData` GPU states in parallel.
3. **Generates auditable scripts upfront:** Inspect any item in the Command Drawer or click **Preview Script** to audit the exact `Apply_Cleanup.ps1` and `Revert_Changes_<TIMESTAMP>.ps1` side by side before anything executes.

---

## Screenshots

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>First-Run Hardware &amp; Power Insights</strong><br>
      <sub>Highlights S0 standby shields, dGPU 0W idle status, hidden <code>PERFBOOSTMODE</code>, and <code>Ultimate Performance</code> on launch—with session persistence in <code>logs/spidown_prefs.json</code>.</sub><br><br>
      <img src="docs/images/hidden-insights.png" alt="Hidden Windows Hardware and Power Insights Modal" width="100%">
    </td>
    <td width="50%" valign="top">
      <strong>Slide-Over Command &amp; Rollback Inspector</strong><br>
      <sub>Click any item to audit plain-English safety reasoning, exact PowerShell execution commands, and auto-generated rollback rules.</sub><br><br>
      <img src="docs/images/command-inspector.png" alt="Spidown Command Inspector Drawer" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Parent -&gt; Child RAM Tree Attribution</strong><br>
      <sub>Rolls child WebView2 helpers into host processes while hard-locking Defender and Audio services and showing active apps read-only.</sub><br><br>
      <img src="docs/images/ram-process-trees.png" alt="RAM and Process Trees tab" width="100%">
    </td>
    <td width="50%" valign="top">
      <strong>Preinstalled &amp; Store App Cleanup + OS De-Provisioning</strong><br>
      <sub>Detects 60+ preinstalled Windows/OEM packages plus dynamic Store apps, consumer-app reinstall lock, and optional <code>Remove-AppxProvisionedPackage -Online</code>.</sub><br><br>
      <img src="docs/images/store-apps-deprovision.png" alt="Store and Preinstalled Apps tab with De-Provision toggle" width="100%">
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Windows Update Lockdown &amp; Auto-Restart Guard</strong><br>
      <sub>Offers either a gentle auto-reboot/driver-overwrite policy block or permanent lockdown across <code>wuauserv</code>, <code>UsoSvc</code>, <code>WaaSMedicSvc</code>, tasks, and policies with snapshot rollback.</sub><br><br>
      <img src="docs/images/windows-update-controls.png" alt="Services and Windows Update control switches" width="100%">
    </td>
    <td width="50%" valign="top">
      <strong>Light Instrumentation Theme</strong><br>
      <sub>One-click dark and light themes with crisp tabular metrics, proportional hardware strip, and offline SVG iconography.</sub><br><br>
      <img src="docs/images/power-hidden-light.png" alt="Power and Hidden tab in Light Mode" width="100%">
    </td>
  </tr>
</table>

---

## Quick Start

### Requirements
- **OS:** Windows 10 or Windows 11
- **Python:** 3.10+ *(uses Python's standard library only — zero `pip install` dependencies)*
- **PowerShell:** Built-in Windows PowerShell 5.1+
- **Browser:** Edge, Chrome, Brave, Vivaldi, or Opera *(auto-detected in borderless `--app` mode; falls back to default browser)*

### Run Locally
```powershell
git clone https://github.com/marufagul/Spidown.git
cd Spidown
.\Spidown.bat
```
Or launch directly from PowerShell:
```powershell
.\Spidown.ps1
```
Headless IT audit export (stdout JSON or output file, zero browser launch):
```powershell
python backend\server.py --scan-json
python backend\server.py --scan-json audit.json
```

---

## Why Diagnostic-First

| Tool | Approach | How Spidown Differs |
| :--- | :--- | :--- |
| **WinUtil** *(Chris Titus Tech)* | Static tweak matrix & WinGet installer | Inspects *your* hardware, battery XML, orphan paths, and running RAM trees before suggesting toggles. |
| **Win11Debloat** *(Raphire)* | CLI preset prompts & batch scripts | Interactive 6-tab visual console with parent-child process trees, caution notes, and upfront script preview. |
| **Bloatynosy** *(BuiltbyBel)* | Compiled C# desktop executable | Zero compiled `.exe` binaries—every line of Python, PowerShell, HTML, and JSON rule logic stays readable plain text. |
| **Winhance** *(memstechtips)* | Conservative PowerShell GUI switches | Adds Modern Standby `S0` hibernation protection, zero-wake dual-GPU `D3` checks, and automatic `Revert_Changes` snapshots. |

---

## What It Analyzes

| Console Tab | Real Telemetry Measured | Safety & Safeguards |
| :--- | :--- | :--- |
| **1. System Pulse** | Health score, `C:` SSD free space & TRIM, RAM + pagefile pressure, dual-GPU state, CPU/DIMM topology, uptime, power plan, **One-Click Tuning Profiles** (`Safe Minimal`, `Laptop Battery & Gaming`, `Strict Privacy`), and **Before/After Baseline Snapshot Diff** | 100% read-only; embeds MCP server bar with **Hide IP** toggle |
| **2. Junk & Leftovers** | Orphaned vendor directories (`Program Files`, `ProgramData`, `AppData`), **secondary fixed-volume (`D:`/`E:`) dev caches & app-root checks**, multi-profile browser caches, dev caches (`npm`, `pip`, `uv`, `Cargo`, `Playwright`, `Gradle`, `Go`), and Windows caches | Moves orphans to **Windows Recycle Bin** *(or optional direct delete)*; downgrades folders containing `.lic`/`.sqlite`/`.db`/`.kdbx` to Caution |
| **3. RAM & Processes** | Groups `Win32_Process` parent-child trees (`SearchHost` -> `EdgeWebView2`, `Widgets`, `Copilot`, `IGCC`, `Teams`, `OneDrive`) + heaviest active user apps | Active apps stay **Read-Only** telemetry; Windows Defender & Audio stay hard-locked |
| **4. Power & Hidden** | `powercfg /a` (`S0` vs `S3`), battery `mWh` wear XML, `LIDACTION`, `HIBERNATEIDLE`, `ASPM`, `PERFBOOSTMODE`, `DEVPKEY_Device_PowerData` GPU `D0`/`D3`, `Ultimate Performance`, Edge detection | Protects hibernation on `S0` laptops; **Microsoft Edge Purge** stays locked until another browser (`Chrome`, `Firefox`, `Opera`, `Brave`, `Vivaldi`) is verified installed while keeping `EdgeWebView2` intact |
| **5. Services & Startup** | Expanded telemetry/subsystem services (`DiagTrack`, `DPS`, `PcaSvc`, `WerSvc`, `RetailDemo`, `wisvc`, `Fax`, `fhsvc`, `DoSvc`), tasks (`WinSAT`, `AnalyzeSystem`, `Appraiser`), **Windows 11 AI/Recall (`DisableAIDataAnalysis`), Edge Sidebar & OneDrive uninstall/unpin**, **Windows Update Policy & Permanent Lockdown** (`wuauserv`, `UsoSvc`, `WaaSMedicSvc` + ACL check), `Run` + **Shell `StartupFolder` `.lnk` verification** | Snapshots exact prior service `Start` DWORDs (`2`/`3`/`4`) and re-enables tasks cleanly on revert; Defender, `Spooler`, `WLAN`, Bluetooth, Audio, and `EdgeWebView2` remain hard-locked |
| **6. Store Apps** | **60+ curated Windows 10/11 & OEM packages** (`Dev Home`, `New Outlook`, `Paint 3D`, `3D Builder/Viewer`, `Maps`, `Mail & Calendar`, `Microsoft Family`, `CrossDevice`, `OneNote`, `Copilot`, `Clipchamp`) **plus dynamic discovery** of unlisted removable Store apps (with live Start Menu names) | Protects Store, `WinGet`, Defender, Codecs, `VCLibs`/runtimes, hardware control panels, Calculator, Notepad, Paint, and Photos; supports per-user `Remove-AppxPackage` (`No UAC`), `DisableWindowsConsumerFeatures = 1` lock, and optional **Provisioned OS image removal** (`Remove-AppxProvisionedPackage -Online`) |

<details>
<summary><strong>Deep Technical Coverage (Windows GUIDs, Registries & Heuristics)</strong></summary>

- **Power Subgroups Audited (`backend/rules/power_rules.json`):** `SUB_BUTTONS` / `LIDACTION` (`5ca83367-...`), `SUB_SLEEP` / `HIBERNATEIDLE` (`9d7815a6-...`), `SUB_PCIEXPRESS` / `ASPM` (`ee12f906-...`), `SUB_PROCESSOR` / `PERFBOOSTMODE` (`be337238-...`), `SUB_USB` / `USBSELECTIVESUSPEND`, `HiberbootEnabled` (Fast Startup), and `Ultimate Performance` (`e9a42b02-d5df-448d-aa00-03f14749eb61`).
- **Dual-GPU Zero-Wake Check:** Queries `DEVPKEY_Device_PowerData` directly via PnP device properties without waking discrete NVIDIA/AMD cards out of `D3 (Off · 0W)`, paired with `DirectXUserGlobalSettings` global power-saving Optimus routing and `HwSchMode` HAGS toggle.
- **Built-In Utility Launchers:** One-click UI buttons for `powercfg /batteryreport`, `powercfg /sleepstudy` (with clean `0x422` DPS diagnostic guidance), Windows Graphics Settings (`ms-settings:display-advancedgraphics`), and classic Control Panel `powercfg.cpl`.

</details>

---

## Safety and Privilege Model

| Phase / Action | Privilege Required | How It Works |
| :--- | :--- | :--- |
| **Full Scan, Battery XML, GPU `D`-State & `/mcp`** | **Standard User (`No UAC`)** | Pure read-only PowerShell & WMI/CIM queries (`0` registry/file mutations) |
| **HKCU Tweaks (`GpuPreferences`, `StorageSense`, `God Mode`, Power Scheme Switch)** | **Standard User (`No UAC`)** | Runs directly under user scope when Restore Point creation is unchecked (`needs_admin: false`) |
| **System Policies (`HKLM` Power Indexes, Services, Fast Startup, Restore Point)** | **Single UAC Prompt at Apply** | Server validates item IDs through `filter_approved_actions()`, builds `Apply` & `Revert` scripts cleanly, and elevates once |

> [!IMPORTANT]
> **Zero arbitrary shell execution from the browser:** `/api/preview` and `/api/apply` accept **approved item IDs only**, never raw shell commands. Protected (`bad`) and read-only (`info`) items are stripped server-side inside [`backend/executor.py`](backend/executor.py), and `Host` headers outside `127.0.0.1` / `localhost` are rejected (`403`).

---

## Built-In Read-Only MCP Server

Every Spidown session starts a local **Model Context Protocol (MCP)** endpoint (`Streamable HTTP` / JSON-RPC 2.0) on `127.0.0.1` alongside the web dashboard so AI coding/diagnostic agents can analyze live machine state cleanly:

```json
{
  "mcpServers": {
    "spidown": {
      "url": "http://127.0.0.1:<port>/mcp?token=<MCP_TOKEN>"
    }
  }
}
```

Use **Copy URL**, **Copy JSON**, or the **Hide IP** switch directly in System Pulse to mask the endpoint while screen-sharing.

| MCP Tool / Resource | Purpose |
| :--- | :--- |
| `spidown_get_summary` | Live OS build, health score, Disk/RAM/pagefile metrics, power plan, and top 4 findings |
| `spidown_get_hardware_power` | `S0`/`S3` sleep capabilities, battery wear `mWh`, hidden AC/DC `PowerSettings`, GPU `D0`/`D3`, CPU/DIMM topology, alternative browsers, and Hidden Insights |
| `spidown_list_items` | Filter audited items by `tab` (`junk`, `ram`, `power`, `svc`, `apps`), safety `tier`, or search substring |
| `spidown_inspect_item` | Retrieve paths, grouped child PIDs/RAM, safety rationale, and PowerShell apply/revert commands for an item ID |
| `spidown_get_ram_trees` | Pull sorted parent-to-child RAM attribution across both background bloat and active user apps |
| `spidown_trigger_rescan` | Trigger a fresh unprivileged live system sweep and return updated metrics |
| `spidown://scan/*` | 4 JSON MCP resources (`summary`, `hardware`, `items`, `findings`) |

---

## Roadmap

`v0.1.0` delivers the full read-only collector, Graphite Instrumentation console, **Power & Dual-GPU** engine, **Windows Update lockdown & policy controls**, **Windows 11 AI/Recall/OneDrive privacy tweaks**, **Shell StartupFolder `.lnk` & multi-volume checks**, **60+ Appx + dynamic Store app discovery with OS de-provisioning**, **One-Click Tuning Profiles & Baseline Snapshot Diffing**, **Headless `--scan-json` CLI export**, WCAG 2.1 AA focus-trapping, combined PowerShell script previewer, rollback snapshots, and read-only MCP server. Future community-driven enhancements:

- **Community Custom Rule Packs:** User-loadable `.json` override rules alongside `backend/rules/` for domain-specific developer or audio workstations.
- **Multi-User Profile Sweeps:** Optional AppData/Store audits spanning secondary Windows user profiles on shared machines.
- **Automated Localization:** Multi-language dashboard string packs contributed cleanly via JSON translation dictionaries.

---

## Community & Standards

- [Project Homepage (`https://marufagul.github.io/Spidown/`)](https://marufagul.github.io/Spidown/) — Landing showcase with Schema.org JSON-LD metadata & FAQ
- [AI Agent Discovery (`llms.txt` / `llms-full.txt`)](llms.txt) · [MCP Registry Manifest (`server.json`)](server.json) — Machine-readable specs following `llmstxt.org` and MCP Registry schemas
- [Technical Architecture](docs/ARCHITECTURE.md) — Concurrent collectors, orphan cross-referencing, localhost gates, and rollback pipeline
- [UI/UX System & API Contract](docs/UI_UX_SYSTEM.md) — Graphite design tokens, `/api/*` routes, and `/mcp` JSON-RPC schema
- [Contributing Guide](CONTRIBUTING.md) — Rule schemas, safety tiers, and local verification
- [Security Policy](SECURITY.md) — Loopback isolation model and vulnerability disclosure
- [Accessibility Statement](ACCESSIBILITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [MIT License](LICENSE)

Contributions improving Windows diagnostics, rule coverage, or accessibility are welcome via our [Issue Templates](.github/ISSUE_TEMPLATE) and [Pull Request Checklist](.github/PULL_REQUEST_TEMPLATE.md).
