## Summary
<!-- Describe what this PR changes and why -->

## Category
- [ ] Diagnostic scanner / rules update (`backend/rules/*.json` or `scanner.py`)
- [ ] Safe execution / rollback (`backend/executor.py`)
- [ ] Localhost API or Read-Only MCP (`backend/server.py`, `backend/mcp_server.py`)
- [ ] Dashboard UI / UX / Accessibility (`ui/index.html`)
- [ ] Documentation / Community health (`README.md`, `docs/`)

## Safety & Transparency Checklist
- [ ] **Zero binaries / external dependencies:** Only Python stdlib, PowerShell 5.1+, and offline HTML/CSS/JS are used (no `.exe` wrappers or CDN links).
- [ ] **Protected allowlist intact:** Protected items (`WinDefend`, `Spooler`, `WlanSvc`, `bthserv`, `Audiosrv`, `EdgeWebView2`) remain `tier: "bad", locked: true`.
- [ ] **Reversible rollback included:** Any registry, service, task, or system change snapshots pre-existing state into `Revert_Changes_*.ps1`.
- [ ] **MCP remains strictly read-only:** No mutating MCP tools introduced.
- [ ] **Clean repo hygiene:** No personal paths, placeholder demo strings, or `logs/` files included.

## Testing Done
<!-- Describe your verification on Windows 10/11 (e.g., `python backend\scanner.py`, Script Preview, Dark/Light UI check) -->
