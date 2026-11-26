# Security Policy

## Supported Versions

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `0.1.x` | Yes | Current release on `main` |
| `< 0.1.0` | No | Pre-release / prototype builds |

---

## Security Architecture & Boundaries

Spidown intentionally exposes a local HTTP dashboard and read-only MCP endpoint on `127.0.0.1`. To prevent abuse by malicious websites, DNS rebinding, or unprivileged local scripts, the server enforces:

1. **Loopback Interface Only:** Binds strictly to `127.0.0.1` on an ephemeral OS-assigned port (never `0.0.0.0`).
2. **Host Header Validation:** Rejects requests whose `Host` header does not match `127.0.0.1` or `localhost`.
3. **Ephemeral 256-Bit Tokens:** Requires distinct per-session tokens (`X-Spidown-Token` for UI/API routes, `MCP_TOKEN` for `/mcp`).
4. **Zero Arbitrary Command Execution:** `/api/preview` and `/api/apply` accept **only** item IDs resolved against server-side allowlisted rule definitions (`backend/executor.py`). Client-supplied PowerShell is never accepted or executed.
5. **Read-Only MCP Boundary:** The `/mcp` JSON-RPC endpoint can strictly read scan telemetry and trigger read-only scans; it has zero mutation tools.
6. **Hard-Locked Protected Allowlist:** Core OS services (`WinDefend`, `Spooler`, `WlanSvc`, `bthserv`, `Audiosrv`, `EdgeWebView2`) cannot be disabled even via forged API requests.

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

If you discover a security flaw (for example: CSRF/token bypass, arbitrary PowerShell injection in script generation, Host validation bypass, path traversal in orphan scanning/deletion, or unsafe privilege escalation):

1. Use **GitHub Private Vulnerability Reporting** under the **Security** tab of `marufagul/Spidown`, **or**
2. Email **marufagul@gmail.com** with the subject `[Spidown Security] <Brief Description>`.

Please include:
- Windows version/build and Python version
- Steps or a minimal proof of concept to reproduce the issue
- Potential impact (e.g., RCE, UAC bypass, accidental system-file deletion)

### Response Timeline
- **Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Fix Plan:** Within **5 business days**, followed by a coordinated fix before public disclosure.
