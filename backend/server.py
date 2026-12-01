"""
Spidown Localhost Bridge Server (127.0.0.1 Only).
- Serves the borderless web dashboard on an ephemeral loopback port.
- Protects all endpoints with a 256-bit CSRF token and strict Host header validation.
- Auto-opens Edge or Chrome in sleek `--app` mode with zero terminal clutter.
"""

import argparse
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import urllib.parse
import webbrowser

# Ensure Spidown root is importable
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from backend.scanner import run_full_scan
from backend.executor import ApplyManager, LOGS_DIR, build_scripts
from backend.mcp_server import MCP_PROTOCOL_VERSION, MCP_TOOLS, SERVER_INFO, handle_mcp_jsonrpc

UI_PATH = os.path.join(ROOT_DIR, "ui", "index.html")
PREFS_PATH = os.path.join(LOGS_DIR, "spidown_prefs.json")
BASELINE_PATH = os.path.join(LOGS_DIR, "Spidown_Baseline.json")
SESSION_TOKEN = secrets.token_urlsafe(32)
MCP_TOKEN = secrets.token_urlsafe(24)
MCP_SESSION_ID = secrets.token_hex(16)
SERVER_PORT = 0
APPLY_MGR = ApplyManager()

SCAN_LOCK = threading.Lock()
PREFS_LOCK = threading.Lock()
SCAN_CACHE = None


def _load_prefs():
    defaults = {"hide_insights_modal": False, "hide_mcp_ip": False, "dismissed_insight_ids": []}
    with PREFS_LOCK:
        if os.path.exists(PREFS_PATH):
            try:
                with open(PREFS_PATH, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    defaults["hide_insights_modal"] = bool(raw.get("hide_insights_modal", False))
                    defaults["hide_mcp_ip"] = bool(raw.get("hide_mcp_ip", False))
                    ids = raw.get("dismissed_insight_ids")
                    if isinstance(ids, list):
                        defaults["dismissed_insight_ids"] = [str(x) for x in ids[:20]]
            except Exception:
                pass
    return defaults


def _save_prefs(updates):
    with PREFS_LOCK:
        cur = {"hide_insights_modal": False, "hide_mcp_ip": False, "dismissed_insight_ids": []}
        if os.path.exists(PREFS_PATH):
            try:
                with open(PREFS_PATH, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    cur.update(raw)
            except Exception:
                pass
        if "hide_insights_modal" in updates:
            cur["hide_insights_modal"] = bool(updates["hide_insights_modal"])
        if "hide_mcp_ip" in updates:
            cur["hide_mcp_ip"] = bool(updates["hide_mcp_ip"])
        if "dismissed_insight_ids" in updates and isinstance(updates["dismissed_insight_ids"], list):
            cur["dismissed_insight_ids"] = [str(x) for x in updates["dismissed_insight_ids"][:20]]
        os.makedirs(LOGS_DIR, exist_ok=True)
        with open(PREFS_PATH, "w", encoding="utf-8") as f:
            json.dump(cur, f, indent=2)
        return cur


def _snapshot_metrics(scan_data):
    m = scan_data.get("meta", {})
    items = scan_data.get("items", [])
    ram = m.get("ram", {})
    disk = m.get("disk", {})
    cnts = m.get("counts", {})
    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "hostname": m.get("hostname", ""),
        "health_score": m.get("health_score", 0),
        "disk_free_gb": float(disk.get("free_gb", 0)),
        "ram_used_mb": round(float(ram.get("used_gb", 0)) * 1024),
        "processes": int(cnts.get("processes", 0)),
        "tasks": int(cnts.get("tasks", 0)),
        "appx": int(cnts.get("appx", 0)),
        "reclaimable_disk_gb": round(sum(i.get("size", 0) for i in items if not i.get("locked") and i.get("tier") != "info"), 2),
        "reclaimable_ram_mb": int(sum(i.get("ram", 0) for i in items if not i.get("locked") and i.get("tier") != "info")),
    }


def _load_baseline():
    with PREFS_LOCK:
        if os.path.exists(BASELINE_PATH):
            try:
                with open(BASELINE_PATH, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
    return None


def _save_baseline(scan_data):
    snap = _snapshot_metrics(scan_data)
    with PREFS_LOCK:
        os.makedirs(LOGS_DIR, exist_ok=True)
        with open(BASELINE_PATH, "w", encoding="utf-8") as f:
            json.dump(snap, f, indent=2)
    return snap


def _snapshot_diff(scan_data, base):
    if not base:
        return None
    cur = _snapshot_metrics(scan_data)
    return {
        "baseline": base,
        "current": cur,
        "delta": {
            "disk_free_gb": round(cur["disk_free_gb"] - float(base.get("disk_free_gb", 0)), 2),
            "ram_used_mb": int(cur["ram_used_mb"] - int(base.get("ram_used_mb", 0))),
            "processes": int(cur["processes"] - int(base.get("processes", 0))),
            "tasks": int(cur["tasks"] - int(base.get("tasks", 0))),
            "health_score": int(cur["health_score"] - int(base.get("health_score", 0))),
        },
    }


def get_scan(force=False):
    global SCAN_CACHE
    with SCAN_LOCK:
        if SCAN_CACHE is None or force:
            SCAN_CACHE = run_full_scan()
        return SCAN_CACHE


def _safe_ui_payload(scan_data):
    """Strip internal server-only action_map before returning JSON to browser."""
    return {
        "meta": scan_data["meta"],
        "findings": scan_data["findings"],
        "hidden_insights": scan_data.get("hidden_insights", []),
        "items": scan_data["items"],
    }


class SpidownHandler(BaseHTTPRequestHandler):
    server_version = "Spidown/0.1.0"

    def log_message(self, format, *args):
        # Suppress noisy HTTP request logging unless debugging
        pass

    def _check_host(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        return host in ("127.0.0.1", "localhost")

    def _check_token(self):
        return self.headers.get("X-Spidown-Token") == SESSION_TOKEN

    def _check_mcp_token(self, parsed):
        if self.headers.get("X-Spidown-Token") == MCP_TOKEN:
            return True
        auth = self.headers.get("Authorization") or ""
        if auth.startswith("Bearer ") and auth[7:].strip() == MCP_TOKEN:
            return True
        qs = urllib.parse.parse_qs(parsed.query)
        return (qs.get("token") or [""])[0] == MCP_TOKEN

    def _mcp_info(self):
        port = SERVER_PORT or self.server.server_address[1]
        base_mcp = f"http://127.0.0.1:{port}/mcp"
        full_url = f"{base_mcp}?token={MCP_TOKEN}"
        return {
            "enabled": True,
            "readonly": True,
            "protocol_version": MCP_PROTOCOL_VERSION,
            "ip": "127.0.0.1",
            "port": port,
            "endpoint": base_mcp,
            "url": full_url,
            "tools": [t["name"] for t in MCP_TOOLS],
        }

    def _send_json(self, obj, code=200, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._check_host():
            self.send_error(403, "Forbidden Host")
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/mcp":
            if not self._check_mcp_token(parsed):
                self._send_json({"error": "Unauthorized MCP token"}, 403)
                return
            if "text/event-stream" in (self.headers.get("Accept") or ""):
                self.send_error(405, "Method Not Allowed")
                return
            self._send_json({
                "status": "ready",
                "readonly": True,
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "serverInfo": SERVER_INFO,
                "tools": [t["name"] for t in MCP_TOOLS],
            })
            return

        if path == "/" or path == "/index.html":
            qs = urllib.parse.parse_qs(parsed.query)
            tok = (qs.get("token") or [""])[0]
            if tok != SESSION_TOKEN:
                self.send_error(403, "Invalid or missing session token. Launch Spidown via Spidown.bat.")
                return
            if not os.path.exists(UI_PATH):
                self.send_error(404, "ui/index.html missing")
                return
            with open(UI_PATH, "r", encoding="utf-8") as f:
                html = f.read()
            # Inject ephemeral token securely into page context
            inject = f'<script>window.__SPIDOWN_TOKEN__ = "{SESSION_TOKEN}";</script>'
            html = html.replace("</head>", inject + "\n</head>", 1)
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if not self._check_token():
            self._send_json({"error": "Unauthorized"}, 403)
            return

        if path == "/api/scan":
            data = get_scan(force=False)
            self._send_json(_safe_ui_payload(data))
            return

        if path == "/api/mcp/info":
            self._send_json(self._mcp_info())
            return

        if path == "/api/prefs":
            self._send_json(_load_prefs())
            return

        if path == "/api/snapshot":
            base = _load_baseline()
            data = get_scan(force=False)
            self._send_json({"has_baseline": base is not None, "diff": _snapshot_diff(data, base)})
            return

        if path == "/api/apply/status":
            self._send_json(APPLY_MGR.get_status())
            return

        if path == "/api/revert/download":
            txt = APPLY_MGR.last_revert_script or "# No changes applied yet."
            fname = APPLY_MGR.last_revert_filename or "Revert_Changes.ps1"
            body = txt.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_error(404, "Not Found")

    def do_POST(self):
        if not self._check_host():
            self._send_json({"error": "Forbidden Host"}, 403)
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            req = json.loads(raw_body.decode("utf-8"))
        except Exception:
            req = None

        if path == "/mcp":
            if not self._check_mcp_token(parsed):
                self._send_json({"error": "Unauthorized MCP token"}, 403)
                return
            code, resp_obj = handle_mcp_jsonrpc(req, get_scan)
            if code == 202 or resp_obj is None:
                self.send_response(202)
                self.send_header("Mcp-Session-Id", MCP_SESSION_ID)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(resp_obj, code=code, extra_headers={"Mcp-Session-Id": MCP_SESSION_ID})
            return

        if not self._check_token():
            self._send_json({"error": "Forbidden"}, 403)
            return
        if req is None:
            req = {}

        if path == "/api/rescan":
            data = get_scan(force=True)
            self._send_json(_safe_ui_payload(data))
            return

        if path == "/api/prefs":
            self._send_json(_save_prefs(req))
            return

        if path == "/api/snapshot":
            data = get_scan(force=False)
            snap = _save_baseline(data)
            self._send_json({"ok": True, "has_baseline": True, "diff": _snapshot_diff(data, snap)})
            return

        if path == "/api/action/open":
            act_name = req.get("action") or ""
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if act_name == "graphics_settings":
                subprocess.Popen(["cmd", "/c", "start", "", "ms-settings:display-advancedgraphics"], creationflags=creationflags)
                self._send_json({"ok": True, "message": "Opened Windows Display Graphics preferences."})
                return
            if act_name == "power_options":
                subprocess.Popen(["control.exe", "powercfg.cpl"], creationflags=creationflags)
                self._send_json({"ok": True, "message": "Opened classic Windows Power Options."})
                return
            if act_name == "battery_report":
                out_html = os.path.join(LOGS_DIR, "battery-report.html")
                res = subprocess.run(["powercfg", "/batteryreport", "/output", out_html], capture_output=True, text=True, creationflags=creationflags, timeout=15)
                if res.returncode == 0 and os.path.exists(out_html):
                    os.startfile(out_html)
                    self._send_json({"ok": True, "path": out_html, "message": "Generated & opened battery-report.html in Spidown\\logs\\."})
                else:
                    self._send_json({"ok": False, "message": res.stderr.strip() or "No battery report available on this machine."}, 400)
                return
            if act_name == "sleep_study":
                out_html = os.path.join(LOGS_DIR, "sleepstudy-report.html")
                res = subprocess.run(["powercfg", "/sleepstudy", "/output", out_html], capture_output=True, text=True, creationflags=creationflags, timeout=15)
                if res.returncode == 0 and os.path.exists(out_html):
                    os.startfile(out_html)
                    self._send_json({"ok": True, "path": out_html, "message": "Generated & opened sleepstudy-report.html in Spidown\\logs\\."})
                else:
                    msg = (res.stdout or res.stderr or "").strip()
                    if "0x422" in msg:
                        msg = "Sleep Study requires Diagnostic Policy Service (DPS) running temporarily (error 0x422)."
                    self._send_json({"ok": False, "message": msg or "Sleep Study unavailable on this system."}, 400)
                return
            self._send_json({"ok": False, "message": "Unknown action."}, 400)
            return

        if path == "/api/preview":
            data = get_scan(force=False)
            ids = req.get("ids") or []
            gpo = req.get("gpo_lock")
            rp = bool(req.get("restore_point", True))
            rec = bool(req.get("recycle_bin", True))
            deprov = bool(req.get("deprovision_appx", False))
            pkg = build_scripts(data, ids, apply_gpo=gpo, create_rp=rp, use_recycle=rec, deprovision_appx=deprov)
            self._send_json({
                "ok": pkg["count"] > 0,
                "count": pkg["count"],
                "needs_admin": pkg["needs_admin"],
                "warnings": pkg["warnings"],
                "apply_script": pkg["apply_script"],
                "revert_script": pkg["revert_script"],
            })
            return

        if path == "/api/apply":
            data = get_scan(force=False)
            ids = req.get("ids") or []
            gpo = req.get("gpo_lock")
            rp = bool(req.get("restore_point", True))
            rec = bool(req.get("recycle_bin", True))
            deprov = bool(req.get("deprovision_appx", False))
            ok, msg = APPLY_MGR.start_apply(data, ids, apply_gpo=gpo, create_rp=rp, use_recycle=rec, deprovision_appx=deprov)
            self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
            return

        if path == "/api/revert/run":
            rpath = APPLY_MGR.get_status().get("revert_path")
            if not rpath or not os.path.exists(rpath):
                self._send_json({"ok": False, "message": "No Revert script available yet."}, 404)
                return
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            q_rpath = "'" + rpath.replace("'", "''") + "'"
            elev = f'Start-Process powershell -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", {q_rpath}) -Verb RunAs'
            subprocess.Popen(["powershell", "-NoProfile", "-Command", elev], creationflags=creationflags)
            self._send_json({"ok": True, "message": "Launched elevated Revert_Changes.ps1"})
            return

        self.send_error(404, "Not Found")


def _find_app_browser():
    """Return an installed Chromium-based browser path for borderless --app launch."""
    pf86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
    pf = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    local = os.environ.get("LOCALAPPDATA", "")
    rels = [
        (pf86, r"Microsoft\Edge\Application\msedge.exe"),
        (pf, r"Microsoft\Edge\Application\msedge.exe"),
        (pf, r"Google\Chrome\Application\chrome.exe"),
        (pf86, r"Google\Chrome\Application\chrome.exe"),
        (local, r"Google\Chrome\Application\chrome.exe"),
        (pf, r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        (pf86, r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        (local, r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        (local, r"Vivaldi\Application\vivaldi.exe"),
        (pf, r"Vivaldi\Application\vivaldi.exe"),
        (local, r"Programs\Opera GX\opera.exe"),
        (local, r"Programs\Opera\opera.exe"),
    ]
    for base, rel in rels:
        if base:
            exe = os.path.join(base, rel)
            if os.path.exists(exe):
                return exe
    return None


def main():
    parser = argparse.ArgumentParser(description="Spidown Diagnostic-First Windows System Console")
    parser.add_argument(
        "--scan-json",
        nargs="?",
        const="-",
        default=None,
        help="Run headless read-only scan and write sanitized JSON to stdout ('-') or file path without starting the UI server.",
    )
    args = parser.parse_args()

    if args.scan_json is not None:
        data = _safe_ui_payload(run_full_scan())
        out_txt = json.dumps(data, indent=2)
        if args.scan_json == "-":
            print(out_txt)
        else:
            parent = os.path.dirname(os.path.abspath(args.scan_json))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(args.scan_json, "w", encoding="utf-8") as f:
                f.write(out_txt)
            print(f"[+] Wrote headless Spidown scan JSON to {args.scan_json}")
        return

    print("==========================================================")
    print("  Spidown v0.1.0 - Read-Only Windows Diagnostic Scanner")
    print("==========================================================")
    print("[*] Running initial read-only system scan (no admin needed)...")
    data = get_scan(force=True)
    m = data["meta"]
    print(f"[+] Scan complete: {m['os']} ({m['hostname']}) | Health Score: {m['health_score']}/100")
    print(f"[+] Found {len(data['items'])} actionable / audited items.")

    global SERVER_PORT
    server = ThreadingHTTPServer(("127.0.0.1", 0), SpidownHandler)
    port = server.server_address[1]
    SERVER_PORT = port
    url = f"http://127.0.0.1:{port}/?token={SESSION_TOKEN}"
    mcp_url = f"http://127.0.0.1:{port}/mcp?token={MCP_TOKEN}"
    print(f"[+] Localhost dashboard active at: http://127.0.0.1:{port}/")
    print(f"[+] Read-Only MCP Endpoint (AI agents): {mcp_url}")

    browser = _find_app_browser()
    if browser:
        print(f"[+] Opening borderless desktop window via {os.path.basename(browser)}...")
        subprocess.Popen([browser, f"--app={url}", "--window-size=1280,820"])
    else:
        webbrowser.open(url)

    print("[*] Press Ctrl+C in this window to close Spidown when finished.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Spidown cleanly...")
        server.shutdown()


if __name__ == "__main__":
    main()
