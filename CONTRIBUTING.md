# Contributing to Spidown

Thank you for helping improve **Spidown**! Because Spidown inspects Windows internals and builds PowerShell system maintenance scripts, safety, transparency, and zero false positives come first.

---

## Core Engineering Principles

1. **Diagnostic-First Always:** Features should measure real disk, RAM, service, or registry state on the user's machine before suggesting actions. Avoid adding unverified blind toggles.
2. **Zero External Runtime Dependencies:**
   - Backend must run solely on **Python 3.10+ standard library** + **Windows PowerShell 5.1+**.
   - Frontend (`ui/index.html`) must remain **100% offline-capable** (no external CDN scripts, analytics, or remote fonts).
   - Never introduce compiled `.exe` wrappers or installers.
3. **Hard-Locked Safety Boundaries:**
   - Never weaken protected components (`WinDefend`, `Spooler`, `WlanSvc`, `bthserv`, `Audiosrv`, `EdgeWebView2`).
   - `/api/apply` and `/api/preview` must strictly resolve trusted action IDs server-side — never execute raw PowerShell strings received from the browser.
   - Keep the built-in MCP server (`backend/mcp_server.py`) **100% read-only**.

---

## Local Development Setup

```powershell
git clone https://github.com/marufagul/Spidown.git
cd Spidown
python backend\scanner.py
.\Spidown.bat
```

### Repository Layout

- `backend/scanner.py` — Read-only Windows telemetry collectors and rule matching
- `backend/power_hardware.py` — Battery health XML, `powercfg`, hidden AC/DC indexes, dual-GPU D0/D3 power states, and Edge guard
- `backend/executor.py` — Script builder (`/api/preview`), Restore Point & `Revert_Changes_*.ps1` engine
- `backend/server.py` — `127.0.0.1` HTTP server, token enforcement, user prefs, and `/mcp` host routing
- `backend/mcp_server.py` — Read-only MCP Streamable HTTP JSON-RPC 2.0 implementation
- `backend/rules/` — Declarative JSON catalogs (`junk_rules.json`, `process_rules.json`, `service_rules.json`, `appx_rules.json`, `power_rules.json`)
- `ui/index.html` — Offline single-page console (dark/light themes, drawer, script preview, MCP card)

---

## Adding a New Rule

Most diagnostics live cleanly inside `backend/rules/*.json`:

1. Pick the right safety tier accurately:
   - `"ok"` **(Safe):** Pure regenerable caches, telemetry-only services/tasks, orphaned shortcuts (`Run` pointing to missing `.exe`), or clearly optional Store wrappers (`Microsoft.Copilot`).
   - `"warn"` **(Caution):** Anything with user-visible trade-offs (`WSearch`, `Package Cache`, `OneDrive`, `Hibernate`, Power Plans, `Xbox`). You **must** provide a clear plain-English `"note"` explaining what trades away.
   - `"bad"` **(Protected, `locked: true`):** Core security, audio, network, printing, or shared runtime hosts.
2. Always define realistic `cmd_preview` and `rev_preview` strings (or corresponding handlers inside `backend/executor.py`) so **every** toggle generates an accurate undo step in `Revert_Changes.ps1`.
3. Never flag OEM vendor roots, active drivers (`NVIDIA`, `Intel`, `AMD`), or OS shared runtimes in orphan heuristics.

---

## Testing Checklist Before Submitting a PR

- Run `python backend\scanner.py` and verify zero crashes, zero false-positive OEM folders in orphans, and valid JSON rules.
- Launch `.\Spidown.bat` and verify:
  - Browser dashboard loads with zero JavaScript console errors in both Dark and Light themes.
  - Clicking **Preview Script** generates valid Apply + Revert PowerShell without mutating Windows.
  - Protected (`bad`) and Read-Only (`info`) rows remain unselectable.
  - No stray log artifacts (`logs/`) or test files are staged for commit.

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE) and adhere to our [Code of Conduct](CODE_OF_CONDUCT.md).
