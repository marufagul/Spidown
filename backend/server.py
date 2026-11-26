"""
Spidown Localhost Bridge Server (127.0.0.1 Only).
- Serves the borderless web dashboard on an ephemeral loopback port.
- Protects all endpoints with a 256-bit CSRF token and strict Host header validation.
- Auto-opens Edge or Chrome in sleek `--app` mode with zero terminal clutter.
"""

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
from backend.executor import ApplyManager, build_scripts

UI_PATH = os.path.join(ROOT_DIR, "ui", "index.html")
SESSION_TOKEN = secrets.token_urlsafe(32)
APPLY_MGR = ApplyManager()

SCAN_LOCK = threading.Lock()
SCAN_CACHE = None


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

    def _send_json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._check_host():
            self.send_error(403, "Forbidden Host")
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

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
        if not self._check_host() or not self._check_token():
            self._send_json({"error": "Forbidden"}, 403)
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            req = json.loads(raw_body.decode("utf-8"))
        except Exception:
            req = {}

        if path == "/api/rescan":
            data = get_scan(force=True)
            self._send_json(_safe_ui_payload(data))
            return

        if path == "/api/preview":
            data = get_scan(force=False)
            ids = req.get("ids") or []
            gpo = req.get("gpo_lock")
            rp = bool(req.get("restore_point", True))
            rec = bool(req.get("recycle_bin", True))
            pkg = build_scripts(data, ids, apply_gpo=gpo, create_rp=rp, use_recycle=rec)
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
            ok, msg = APPLY_MGR.start_apply(data, ids, apply_gpo=gpo, create_rp=rp, use_recycle=rec)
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
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def main():
    print("==========================================================")
    print("  Spidown v0.1.0 - Read-Only Windows Diagnostic Scanner")
    print("==========================================================")
    print("[*] Running initial read-only system scan (no admin needed)...")
    data = get_scan(force=True)
    m = data["meta"]
    print(f"[+] Scan complete: {m['os']} ({m['hostname']}) | Health Score: {m['health_score']}/100")
    print(f"[+] Found {len(data['items'])} actionable / audited items.")

    server = ThreadingHTTPServer(("127.0.0.1", 0), SpidownHandler)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/?token={SESSION_TOKEN}"
    print(f"[+] Localhost dashboard active at: http://127.0.0.1:{port}/")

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
