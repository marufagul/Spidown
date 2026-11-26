"""
Spidown Safe Execution, Script Preview & Rollback Engine.
- Validates IDs against server-side scan cache & hard-locked protected allowlist.
- Builds auditable Apply & Revert scripts shared identically by Preview and Execute.
- Snapshots pre-change state & writes `Revert_Changes_<TIMESTAMP>.ps1`.
- Creates System Restore Point and runs a single clean UAC elevation when required.
- Deletes abandoned orphans to the Windows Recycle Bin by default.
"""

import ctypes
import json
import os
import subprocess
import threading
import time
from datetime import datetime

LOGS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(LOGS_DIR, exist_ok=True)


def _ps_quote(s):
    return "'" + str(s).replace("'", "''") + "'"


def _build_item_commands(iid, act, use_recycle):
    """Return (apply_cmd_lines, revert_cmd_lines) for a single validated action."""
    kind = act["kind"]
    app = []
    rev = []

    if kind == "clean_cache_dirs":
        for p in act.get("paths", []):
            qp = _ps_quote(p)
            app.append(
                f"if (Test-Path -LiteralPath {qp}) {{ Get-ChildItem -LiteralPath {qp} -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }}"
            )
        rev.append(f"# {act['name']}: Cache rebuilds automatically when used.")

    elif kind == "clean_system_cache":
        age = act.get("min_age_days", 0)
        stop_svc = act.get("stop_service", "")
        prefixes = act.get("file_prefixes") or []
        if stop_svc:
            app.append(f"Stop-Service -Name {_ps_quote(stop_svc)} -Force -ErrorAction SilentlyContinue")
        for p in act.get("paths", []):
            qp = _ps_quote(p)
            if prefixes:
                for pf in prefixes:
                    qflt = _ps_quote(f"{pf}*")
                    app.append(
                        f"if (Test-Path -LiteralPath {qp}) {{ Get-ChildItem -LiteralPath {qp} -Filter {qflt} -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }}"
                    )
            elif age > 0:
                app.append(
                    f"if (Test-Path -LiteralPath {qp}) {{ Get-ChildItem -LiteralPath {qp} -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {{ $_.LastWriteTime -lt (Get-Date).AddDays(-{age}) }} | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }}"
                )
            else:
                app.append(
                    f"if (Test-Path -LiteralPath {qp}) {{ Get-ChildItem -LiteralPath {qp} -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }}"
                )
        if stop_svc:
            app.append(f"Start-Service -Name {_ps_quote(stop_svc)} -ErrorAction SilentlyContinue")
        rev.append(f"# {act['name']}: System cache regenerates on demand.")

    elif kind == "delete_orphan_dir":
        qp = _ps_quote(act["path"])
        if use_recycle:
            app.extend([
                f"if (Test-Path -LiteralPath {qp}) {{",
                "  try {",
                f"    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory({qp}, 'OnlyErrorDialogs', 'SendToRecycleBin')",
                "  } catch {",
                f"    Remove-Item -LiteralPath {qp} -Recurse -Force -ErrorAction SilentlyContinue",
                "  }",
                "}",
            ])
            rev.append(f"# Orphan '{act['path']}' was sent to Windows Recycle Bin (restorable for 30 days).")
        else:
            app.append(f"if (Test-Path -LiteralPath {qp}) {{ Remove-Item -LiteralPath {qp} -Recurse -Force -ErrorAction SilentlyContinue }}")

    elif kind == "process_action":
        cid = act.get("cmd_id", "")
        if cid == "disable_web_search":
            app.extend([
                "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' -Name 'DisableWebSearch' -Value 1 -Type DWord",
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' -Name 'ConnectedSearchUseWeb' -Value 0 -Type DWord",
                "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer' -Name 'DisableSearchBoxSuggestions' -Value 1 -Type DWord",
                "Stop-Process -Name SearchHost,msedgewebview2 -Force -ErrorAction SilentlyContinue",
            ])
            rev.extend([
                "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search' -Name 'DisableWebSearch','ConnectedSearchUseWeb' -ErrorAction SilentlyContinue",
                "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer' -Name 'DisableSearchBoxSuggestions' -ErrorAction SilentlyContinue",
            ])
        elif cid == "remove_widgets_appx":
            app.extend([
                "Get-AppxPackage '*WebExperience*' | Remove-AppxPackage -ErrorAction SilentlyContinue",
                "Get-AppxPackage '*WidgetsPlatformRuntime*' | Remove-AppxPackage -ErrorAction SilentlyContinue",
                "Stop-Process -Name WidgetBoard,WidgetService,Widgets -Force -ErrorAction SilentlyContinue",
            ])
            rev.append("winget install --id 9MSSGKG348SP --source msstore --accept-package-agreements")
        elif cid == "remove_copilot_appx":
            app.extend([
                "Get-AppxPackage '*Microsoft.Copilot*' | Remove-AppxPackage -ErrorAction SilentlyContinue",
                "Stop-Process -Name Copilot -Force -ErrorAction SilentlyContinue",
            ])
            rev.append("winget install --id 9NHTSMRB6KFW --source msstore --accept-package-agreements")
        elif cid == "disable_igcc_resident":
            app.extend([
                "Stop-Service 'OneApp.IGCC.WinService' -Force -ErrorAction SilentlyContinue",
                "Set-Service 'OneApp.IGCC.WinService' -StartupType Manual -ErrorAction SilentlyContinue",
                "Stop-Process -Name IGCCTray,IGCC -Force -ErrorAction SilentlyContinue",
            ])
            rev.extend([
                "Set-Service 'OneApp.IGCC.WinService' -StartupType Automatic -ErrorAction SilentlyContinue",
                "Start-Service 'OneApp.IGCC.WinService' -ErrorAction SilentlyContinue",
            ])
        elif cid == "disable_onedrive_autostart":
            app.extend([
                "Stop-Process -Name OneDrive -Force -ErrorAction SilentlyContinue",
                "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'OneDrive' -ErrorAction SilentlyContinue",
            ])
            rev.append("Start-Process \"$env:LOCALAPPDATA\\Microsoft\\OneDrive\\OneDrive.exe\" -ArgumentList '/background' -ErrorAction SilentlyContinue")
        elif cid == "disable_teams_autostart":
            app.extend([
                "Stop-Process -Name Teams,ms-teams -Force -ErrorAction SilentlyContinue",
                "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'com.squirrel.Teams.Teams' -ErrorAction SilentlyContinue",
            ])
            rev.append("# Re-enable Teams autostart in Microsoft Teams Settings -> General")
        elif cid == "remove_phonelink":
            app.extend([
                "Get-AppxPackage 'Microsoft.YourPhone' | Remove-AppxPackage -ErrorAction SilentlyContinue",
                "Stop-Process -Name PhoneExperienceHost -Force -ErrorAction SilentlyContinue",
            ])
            rev.append("winget install --id 9NMPG99PQLSN --source msstore --accept-package-agreements")
        elif cid == "disable_gamedvr":
            app.extend([
                "New-Item -Path 'HKCU:\\System\\GameConfigStore' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKCU:\\System\\GameConfigStore' -Name 'GameDVR_Enabled' -Value 0 -Type DWord",
                "New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR' -Name 'AppCaptureEnabled' -Value 0 -Type DWord",
                "Stop-Process -Name GameBar,GameBarFTServer -Force -ErrorAction SilentlyContinue",
            ])
            rev.append("Set-ItemProperty -Path 'HKCU:\\System\\GameConfigStore' -Name 'GameDVR_Enabled' -Value 1 -Type DWord -ErrorAction SilentlyContinue")

    elif kind == "disable_services":
        prior_modes = act.get("prior_start_modes") or {}
        for sn in act.get("service_names", []):
            qsn = _ps_quote(sn)
            orig = prior_modes.get(sn, "Manual")
            ps_mode = "Automatic" if str(orig).lower().startswith("auto") else "Manual"
            rev.append(f"Set-Service -Name {qsn} -StartupType {ps_mode} -ErrorAction SilentlyContinue")
            if sn.lower() == "dosvc":
                app.extend([
                    "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Force | Out-Null",
                    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name 'DODownloadMode' -Value 0 -Type DWord",
                    f"Stop-Service -Name {qsn} -Force -ErrorAction SilentlyContinue",
                    f"Set-Service -Name {qsn} -StartupType Manual -ErrorAction SilentlyContinue",
                ])
            else:
                app.extend([
                    f"Stop-Service -Name {qsn} -Force -ErrorAction SilentlyContinue",
                    f"Set-Service -Name {qsn} -StartupType Disabled -ErrorAction SilentlyContinue",
                    f"sc.exe config {sn} start= disabled 2>$null | Out-Null",
                ])

    elif kind == "disable_tasks":
        for tp, tn in act.get("tasks", []):
            qtp, qtn = _ps_quote(tp), _ps_quote(tn)
            app.append(f"Disable-ScheduledTask -TaskPath {qtp} -TaskName {qtn} -ErrorAction SilentlyContinue | Out-Null")
            rev.append(f"Enable-ScheduledTask -TaskPath {qtp} -TaskName {qtn} -ErrorAction SilentlyContinue | Out-Null")

    elif kind == "remove_startup_key":
        reg_root = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" if act["scope"] == "HKCU" else "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
        qn = _ps_quote(act["reg_name"])
        qv = _ps_quote(act["reg_value"])
        app.append(f"Remove-ItemProperty -Path {_ps_quote(reg_root)} -Name {qn} -ErrorAction SilentlyContinue")
        rev.append(f"New-ItemProperty -Path {_ps_quote(reg_root)} -Name {qn} -Value {qv} -PropertyType String -Force | Out-Null")

    elif kind == "system_tweak":
        cid = act.get("cmd_id", "")
        if cid == "disable_cdm_ads":
            app.extend([
                "$cdm = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager'",
                "New-Item -Path $cdm -Force | Out-Null",
                "foreach ($k in @('SystemPaneSuggestionsEnabled','SilentInstalledAppsEnabled','SoftLandingEnabled','SubscribedContent-338388Enabled','SubscribedContent-338389Enabled','SubscribedContent-338393Enabled')) {",
                "  Set-ItemProperty -Path $cdm -Name $k -Value 0 -Type DWord -ErrorAction SilentlyContinue",
                "}",
            ])
            rev.append("Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' -Name 'SystemPaneSuggestionsEnabled' -Value 1 -Type DWord -ErrorAction SilentlyContinue")
        elif cid == "disable_bg_apps":
            app.extend([
                "New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications' -Name 'GlobalUserDisabled' -Value 1 -Type DWord",
            ])
            rev.append("Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications' -Name 'GlobalUserDisabled' -Value 0 -Type DWord -ErrorAction SilentlyContinue")
        elif cid == "disable_copilot_policy":
            app.extend([
                "New-Item -Path 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot' -Name 'TurnOffWindowsCopilot' -Value 1 -Type DWord",
                "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name 'ShowCopilotButton' -Value 0 -Type DWord -ErrorAction SilentlyContinue",
            ])
            rev.extend([
                "Remove-ItemProperty -Path 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot' -Name 'TurnOffWindowsCopilot' -ErrorAction SilentlyContinue",
                "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name 'ShowCopilotButton' -Value 1 -Type DWord -ErrorAction SilentlyContinue",
            ])
        elif cid == "hide_taskbar_widgets":
            app.extend([
                "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name 'TaskbarDa' -Value 0 -Type DWord -ErrorAction SilentlyContinue",
            ])
            rev.append("Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name 'TaskbarDa' -Value 1 -Type DWord -ErrorAction SilentlyContinue")
        elif cid == "disable_edge_boost":
            app.extend([
                "New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -Name 'StartupBoostEnabled' -Value 0 -Type DWord",
                "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -Name 'BackgroundModeEnabled' -Value 0 -Type DWord",
            ])
            rev.extend([
                "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -Name 'StartupBoostEnabled','BackgroundModeEnabled' -ErrorAction SilentlyContinue",
            ])
        elif cid == "disable_gamedvr":
            app.extend([
                "New-Item -Path 'HKCU:\\System\\GameConfigStore' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKCU:\\System\\GameConfigStore' -Name 'GameDVR_Enabled' -Value 0 -Type DWord",
                "New-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR' -Force | Out-Null",
                "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\GameDVR' -Name 'AppCaptureEnabled' -Value 0 -Type DWord",
            ])
            rev.append("Set-ItemProperty -Path 'HKCU:\\System\\GameConfigStore' -Name 'GameDVR_Enabled' -Value 1 -Type DWord -ErrorAction SilentlyContinue")
        elif cid == "fast_ui_animations":
            app.extend([
                "Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop\\WindowMetrics' -Name 'MinAnimate' -Value '0' -Type String -ErrorAction SilentlyContinue",
                "Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name 'MenuShowDelay' -Value '100' -Type String -ErrorAction SilentlyContinue",
            ])
            rev.extend([
                "Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop\\WindowMetrics' -Name 'MinAnimate' -Value '1' -Type String -ErrorAction SilentlyContinue",
                "Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name 'MenuShowDelay' -Value '400' -Type String -ErrorAction SilentlyContinue",
            ])
        elif cid == "set_power_highperf":
            prior_guid = act.get("prior_scheme_guid") or "381b4222-f694-41f0-9685-ff5bb260df2e"
            app.append("powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
            rev.append(f"powercfg /setactive {prior_guid}")
        elif cid == "disable_hibernate":
            app.append("powercfg /hibernate off")
            rev.append("powercfg /hibernate on")

    elif kind == "remove_appx":
        qpkg = _ps_quote(act["pkg_name"])
        app.append(f"Get-AppxPackage -Name {qpkg} | Remove-AppxPackage -ErrorAction SilentlyContinue")
        if act.get("winget_id"):
            rev.append(f"winget install --id {act['winget_id']} --source msstore --accept-package-agreements")
        else:
            rev.append(f"# Store package {act['pkg_name']} can be restored from Microsoft Store")

    return app, rev


def filter_approved_actions(scan_data, selected_ids):
    """Validate client IDs against server scan_data and strip hard-locked / read-only entries."""
    action_map = scan_data.get("action_map", {})
    items_by_id = {i["id"]: i for i in scan_data.get("items", [])}
    approved = []
    seen = set()
    for iid in selected_ids:
        if iid in seen:
            continue
        seen.add(iid)
        act = action_map.get(iid)
        ui_item = items_by_id.get(iid)
        if not act or not ui_item:
            continue
        if act.get("locked") or act.get("tier") in ("bad", "info"):
            continue
        approved.append((iid, act, ui_item))
    return approved


def build_scripts(scan_data, selected_ids, apply_gpo=None, create_rp=True, use_recycle=True, ts=None, status_json_path=None):
    """
    Generate exact combined Apply and Revert PowerShell scripts cleanly.
    Shared by both read-only Preview (`POST /api/preview`) and Execution (`POST /api/apply`).
    """
    approved = filter_approved_actions(scan_data, selected_ids)
    ts = ts or datetime.now().strftime("%Y%m%d_%H%M%S")
    date_short = ts[:8]
    status_target = status_json_path or os.path.join(LOGS_DIR, f"Spidown_Status_{ts}.json")
    needs_admin = any(act.get("needs_admin") for _, act, _ in approved) or (apply_gpo is not None) or create_rp
    warnings = [u["name"] for _, act, u in approved if act.get("tier") == "warn"]

    apply_lines = [
        f"# Spidown_Apply_{ts}.ps1 — Auto-generated plain-text execution script",
        "$ErrorActionPreference = 'Continue'",
        "Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction SilentlyContinue",
        f"$statusFile = {_ps_quote(status_target)}",
        "$script:SpidownResults = New-Object System.Collections.Generic.List[object]",
        "function Write-Step($s, $err='') {",
        "  @{step=$s; error=$err; results=$script:SpidownResults} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $statusFile -Encoding UTF8",
        "}",
        "function Add-Result($id, $name, $status, $detail='') {",
        "  $script:SpidownResults.Add([PSCustomObject]@{id=$id; name=$name; status=$status; detail=$detail})",
        "}",
        "Write-Step 0",
        "Write-Step 1",
    ]
    revert_lines = [
        f"# Revert_Changes_{ts}.ps1 — Auto-generated by Spidown",
        "# Run in elevated PowerShell if restoring services, tasks, or HKLM policies.",
        "Write-Host 'Restoring pre-Spidown Windows configuration...' -ForegroundColor Cyan",
    ]

    if create_rp:
        apply_lines.extend([
            "try {",
            "  Enable-ComputerRestore -Drive 'C:\\' -ErrorAction SilentlyContinue",
            f"  Checkpoint-Computer -Description 'Before_Spidown_{date_short}' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop",
            "  Add-Result 'restore_point' 'System Restore Point' 'ok' 'Checkpoint created'",
            "} catch {",
            "  Add-Result 'restore_point' 'System Restore Point' 'skipped' 'Skipped or 24h cooldown active'",
            "}",
        ])

    apply_lines.append("Write-Step 2")

    for iid, act, _ui_item in approved:
        item_app, item_rev = _build_item_commands(iid, act, use_recycle)
        q_id = _ps_quote(iid)
        q_name = _ps_quote(act["name"])
        apply_lines.append(f"# --- {act['name']} ({iid}) ---")
        apply_lines.append("try {")
        for line in item_app:
            apply_lines.append("  " + line)
        apply_lines.append(f"  Add-Result {q_id} {q_name} 'ok' 'Applied'")
        apply_lines.append("} catch {")
        apply_lines.append(f"  Add-Result {q_id} {q_name} 'error' $_.Exception.Message")
        apply_lines.append("}")
        revert_lines.extend(item_rev)

    if apply_gpo is not None:
        val = 1 if apply_gpo else 0
        apply_lines.extend([
            "# --- Store Consumer App Policy Lock (gpo_lock) ---",
            "try {",
            "  New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent' -Force | Out-Null",
            f"  Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent' -Name 'DisableWindowsConsumerFeatures' -Value {val} -Type DWord",
            "  New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsStore' -Force | Out-Null",
            f"  Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\WindowsStore' -Name 'DisableWindowsConsumerFeatures' -Value {val} -Type DWord",
            "  Add-Result 'gpo_lock' 'Consumer Features Policy Lock' 'ok' 'Policy updated'",
            "} catch {",
            "  Add-Result 'gpo_lock' 'Consumer Features Policy Lock' 'error' $_.Exception.Message",
            "}",
        ])
        revert_lines.append(
            f"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent' -Name 'DisableWindowsConsumerFeatures' -Value {1 - val} -Type DWord -ErrorAction SilentlyContinue"
        )

    apply_lines.append("Write-Step 3")
    revert_lines.append("Write-Host 'Spidown revert finished.' -ForegroundColor Green")

    return {
        "approved": approved,
        "apply_script": "\n".join(apply_lines),
        "revert_script": "\n".join(revert_lines),
        "needs_admin": needs_admin,
        "warnings": warnings,
        "count": len(approved) + (1 if apply_gpo is not None else 0),
    }


class ApplyManager:
    def __init__(self):
        self._lock = threading.Lock()
        self.state = {
            "running": False,
            "step": 0,
            "done": False,
            "error": "",
            "summary": "",
            "revert_path": "",
            "revert_filename": "",
            "applied_count": 0,
            "disk_freed_gb": 0.0,
            "ram_reclaimed_mb": 0,
            "results": [],
        }
        self.last_revert_script = ""
        self.last_revert_filename = "Revert_Changes.ps1"

    def get_status(self):
        with self._lock:
            out = dict(self.state)
            out["results"] = list(self.state.get("results") or [])
            return out

    def start_apply(self, scan_data, selected_ids, apply_gpo=None, create_rp=True, use_recycle=True):
        with self._lock:
            if self.state["running"]:
                return False, "An apply operation is already running."

            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            status_json_path = os.path.join(LOGS_DIR, f"Spidown_Status_{ts}.json")
            pkg = build_scripts(
                scan_data,
                selected_ids,
                apply_gpo=apply_gpo,
                create_rp=create_rp,
                use_recycle=use_recycle,
                ts=ts,
                status_json_path=status_json_path,
            )
            approved = pkg["approved"]
            if not approved and apply_gpo is None:
                return False, "No valid, unlocked items selected."

            self.state = {
                "running": True,
                "step": 0,
                "done": False,
                "error": "",
                "summary": "",
                "revert_path": "",
                "revert_filename": "",
                "applied_count": pkg["count"],
                "disk_freed_gb": round(sum(u.get("size", 0) for _, _, u in approved), 2),
                "ram_reclaimed_mb": sum(u.get("ram", 0) for _, _, u in approved),
                "results": [],
            }

        t = threading.Thread(
            target=self._run_worker,
            args=(ts, status_json_path, pkg),
            daemon=True,
        )
        t.start()
        return True, "Started"

    def _run_worker(self, ts, status_json_path, pkg):
        apply_ps_path = os.path.join(LOGS_DIR, f"Spidown_Apply_{ts}.ps1")
        revert_ps_path = os.path.join(LOGS_DIR, f"Revert_Changes_{ts}.ps1")

        revert_text = pkg["revert_script"]
        with open(revert_ps_path, "w", encoding="utf-8") as f:
            f.write(revert_text)
        with open(apply_ps_path, "w", encoding="utf-8") as f:
            f.write(pkg["apply_script"])

        self.last_revert_script = revert_text
        self.last_revert_filename = os.path.basename(revert_ps_path)

        with self._lock:
            self.state["step"] = 1
            self.state["revert_path"] = revert_ps_path
            self.state["revert_filename"] = self.last_revert_filename

        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        try:
            if pkg["needs_admin"] and not is_admin:
                arg_list = f'@("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", {_ps_quote(apply_ps_path)})'
                elev_cmd = f"Start-Process powershell -ArgumentList {arg_list} -Verb RunAs -Wait"
                proc = subprocess.Popen(
                    ["powershell", "-NoProfile", "-Command", elev_cmd],
                    creationflags=creationflags,
                )
            else:
                proc = subprocess.Popen(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", apply_ps_path],
                    creationflags=creationflags,
                )

            final_results = []
            while proc.poll() is None:
                if os.path.exists(status_json_path):
                    try:
                        with open(status_json_path, "r", encoding="utf-8-sig") as sf:
                            st = json.load(sf)
                            final_results = st.get("results") or final_results
                            with self._lock:
                                self.state["step"] = max(self.state["step"], int(st.get("step", 0)))
                    except Exception:
                        pass
                time.sleep(0.4)

            if os.path.exists(status_json_path):
                try:
                    with open(status_json_path, "r", encoding="utf-8-sig") as sf:
                        st = json.load(sf)
                        final_results = st.get("results") or final_results
                except Exception:
                    pass

            if proc.returncode != 0:
                with self._lock:
                    self.state["running"] = False
                    self.state["done"] = True
                    self.state["results"] = final_results
                    self.state["error"] = "Elevation was cancelled or PowerShell exited with an error."
                return

            err_count = sum(1 for r in final_results if isinstance(r, dict) and r.get("status") == "error")
            ok_count = self.state["applied_count"] - err_count
            summary = (
                f"{ok_count} change(s) applied cleanly"
                + (f" ({err_count} reported error)" if err_count else "")
                + f" · {os.path.basename(revert_ps_path)} saved to Spidown\\logs\\."
            )
            with self._lock:
                self.state["step"] = 4
                self.state["running"] = False
                self.state["done"] = True
                self.state["results"] = final_results
                self.state["summary"] = summary
        except Exception as e:
            with self._lock:
                self.state["running"] = False
                self.state["done"] = True
                self.state["error"] = str(e)
