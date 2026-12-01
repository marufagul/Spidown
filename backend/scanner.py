"""
Spidown Read-Only Windows Diagnostic Scanner.
Collects real Disk, RAM (with Parent -> Child process attribution),
Abandoned Leftovers, Services, Scheduled Tasks, Startup items, and Appx footprints
using zero destructive operations and zero Admin prompts.
"""

import json
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from backend.power_hardware import build_hardware_power_section, collect_hardware_power_telemetry

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")


def _load_json(filename):
    with open(os.path.join(RULES_DIR, filename), "r", encoding="utf-8") as f:
        return json.load(f)


def _dir_size_bytes(path, min_age_days=0, max_seconds=1.8, file_prefixes=None):
    """Fast iterative directory size measurement with optional age/prefix filter & timeout guard."""
    if not path or not os.path.exists(path):
        return 0, None
    total = 0
    newest_mtime = 0.0
    cutoff = time.time() - (min_age_days * 86400) if min_age_days > 0 else None
    prefixes = tuple(p.lower() for p in file_prefixes) if file_prefixes else None
    start_t = time.monotonic()
    stack = [path]
    while stack:
        if time.monotonic() - start_t > max_seconds:
            break
        curr = stack.pop()
        try:
            with os.scandir(curr) as it:
                for entry in it:
                    try:
                        if entry.is_file(follow_symlinks=False):
                            if prefixes and not entry.name.lower().startswith(prefixes):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            if st.st_mtime > newest_mtime:
                                newest_mtime = st.st_mtime
                            if cutoff is None or st.st_mtime < cutoff:
                                total += st.st_size
                        elif entry.is_dir(follow_symlinks=False) and not prefixes:
                            stack.append(entry.path)
                    except (PermissionError, OSError):
                        pass
        except (PermissionError, OSError):
            pass
    return total, newest_mtime


def _check_sensitive_files(path):
    """Inspects top 2 levels of an orphan folder for license keys or user databases."""
    hits = []
    try:
        for entry in os.scandir(path):
            if entry.is_file(follow_symlinks=False):
                ext = os.path.splitext(entry.name)[1].lower()
                if ext in (".lic", ".sqlite", ".db", ".kdbx"):
                    hits.append(entry.name)
            elif entry.is_dir(follow_symlinks=False):
                try:
                    for sub in os.scandir(entry.path):
                        if sub.is_file(follow_symlinks=False):
                            ext = os.path.splitext(sub.name)[1].lower()
                            if ext in (".lic", ".sqlite", ".db", ".kdbx"):
                                hits.append(sub.name)
                except (PermissionError, OSError):
                    pass
    except (PermissionError, OSError):
        pass
    return hits[:3]


def _collect_windows_telemetry():
    """Single fast PowerShell telemetry sweep (100% read-only)."""
    ps_script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$pf = Get-CimInstance Win32_PageFileUsage
$disk = Get-PhysicalDisk | Select-Object -First 1 FriendlyName, MediaType
$rawScheme = (powercfg /getactivescheme) | Out-String
$scheme = ($rawScheme -replace '(?s).*\((.+)\).*','$1').Trim()
$schemeGuid = if ($rawScheme -match '([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})') { $Matches[1] } else { '' }

$procs = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, WorkingSetSize, ExecutablePath
$svcs = Get-CimInstance Win32_Service | Select-Object Name, DisplayName, @{N='Status';E={$_.State}}, StartMode, PathName
$tasks = Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | Select-Object TaskName, TaskPath, @{N='State';E={$_.State.ToString()}}
$appx = Get-AppxPackage | Select-Object Name, PackageFamilyName, PackageFullName, Publisher, InstallLocation, IsFramework, IsResourcePackage, NonRemovable, @{N='SignatureKind';E={$_.SignatureKind.ToString()}}
$startApps = Get-StartApps | Select-Object Name, AppID

$uninstall = @()
foreach ($regPath in @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)) {
    Get-ItemProperty $regPath | Where-Object { $_.DisplayName } | ForEach-Object {
        $uninstall += [PSCustomObject]@{
            DisplayName = $_.DisplayName
            Publisher = $_.Publisher
            InstallLocation = $_.InstallLocation
        }
    }
}

$runKeys = @()
foreach ($rk in @(
    @{Scope='HKCU'; Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Approved='HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'},
    @{Scope='HKLM'; Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Approved='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'}
)) {
    $appProps = if (Test-Path $rk.Approved) { Get-ItemProperty $rk.Approved } else { $null }
    if (Test-Path $rk.Path) {
        $props = Get-ItemProperty $rk.Path
        $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
            $disabledFlag = $false
            if ($appProps -and $appProps.PSObject.Properties[$_.Name]) {
                $bytes = $appProps.PSObject.Properties[$_.Name].Value
                if ($bytes -is [byte[]] -and $bytes.Length -gt 0 -and ($bytes[0] -eq 3 -or $bytes[0] -eq 7)) {
                    $disabledFlag = $true
                }
            }
            $runKeys += [PSCustomObject]@{
                Scope = $rk.Scope
                Name = $_.Name
                Value = [string]$_.Value
                Disabled = $disabledFlag
            }
        }
    }
}

$gpoVal = 0
$p1 = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -Name 'DisableWindowsConsumerFeatures').DisableWindowsConsumerFeatures
$p2 = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore' -Name 'DisableWindowsConsumerFeatures').DisableWindowsConsumerFeatures
if ($p1 -eq 1 -or $p2 -eq 1) { $gpoVal = 1 }
$doMode = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' -Name 'DODownloadMode').DODownloadMode

$wuSvcs = @{}
$wuAcls = @{}
foreach ($ws in @('wuauserv','UsoSvc','WaaSMedicSvc')) {
    $wp = "HKLM:\SYSTEM\CurrentControlSet\Services\$ws"
    if (Test-Path $wp) {
        $wuSvcs[$ws] = (Get-ItemProperty $wp -Name 'Start').Start
        $acc = (Get-Acl $wp).AccessToString
        $wuAcls[$ws] = ($acc -match 'BUILTIN\\Administrators.*(FullControl|WriteKey)')
    }
}
$wuAuPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$wuBasePath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$wuPol = [PSCustomObject]@{
    no_auto_update = (Get-ItemProperty $wuAuPath -Name 'NoAutoUpdate').NoAutoUpdate
    au_options = (Get-ItemProperty $wuAuPath -Name 'AUOptions').AUOptions
    no_auto_reboot = (Get-ItemProperty $wuAuPath -Name 'NoAutoRebootWithLoggedOnUsers').NoAutoRebootWithLoggedOnUsers
    no_wu_net = (Get-ItemProperty $wuBasePath -Name 'DoNotConnectToWindowsUpdateInternetLocations').DoNotConnectToWindowsUpdateInternetLocations
    disable_access = (Get-ItemProperty $wuBasePath -Name 'DisableWindowsUpdateAccess').DisableWindowsUpdateAccess
    exclude_drivers = (Get-ItemProperty $wuBasePath -Name 'ExcludeWUDriversInQualityUpdates').ExcludeWUDriversInQualityUpdates
}

$volumes = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    $tot = [math]::Round([double]$_.Size / 1GB, 1)
    $free = [math]::Round([double]$_.FreeSpace / 1GB, 1)
    [PSCustomObject]@{
        drive = [string]$_.DeviceID
        label = ([string]$_.VolumeName).Trim()
        total_gb = $tot
        free_gb = $free
        pct = if ($tot -gt 0) { [int][math]::Round((($tot - $free) / $tot) * 100) } else { 0 }
    }
})

$wsh = New-Object -ComObject WScript.Shell
$startupFolder = @()
foreach ($sf in @(
    @{Scope='HKCU'; Dir="$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"; Approved='HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'},
    @{Scope='HKLM'; Dir="$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"; Approved='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'}
)) {
    if (Test-Path $sf.Dir) {
        $sfApp = if (Test-Path $sf.Approved) { Get-ItemProperty $sf.Approved } else { $null }
        Get-ChildItem -LiteralPath $sf.Dir -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
            $dis = $false
            if ($sfApp -and $sfApp.PSObject.Properties[$_.Name]) {
                $b = $sfApp.PSObject.Properties[$_.Name].Value
                if ($b -is [byte[]] -and $b.Length -gt 0 -and ($b[0] -eq 3 -or $b[0] -eq 7)) { $dis = $true }
            }
            $tgt = ''
            if ($_.Extension -eq '.lnk') {
                try { $tgt = [string]($wsh.CreateShortcut($_.FullName).TargetPath) } catch {}
            }
            $startupFolder += [PSCustomObject]@{
                Scope = $sf.Scope
                Name = $_.Name
                Path = $_.FullName
                Target = $tgt
                Disabled = $dis
            }
        }
    }
}

$odSetup = @("$env:SystemRoot\System32\OneDriveSetup.exe","$env:SystemRoot\SysWOW64\OneDriveSetup.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$odReg = Get-ItemProperty 'HKCU:\Software\Microsoft\OneDrive'
$odPol = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -Name 'DisableFileSyncNGSC').DisableFileSyncNGSC
$onedrive = [PSCustomObject]@{
    installed = [bool]($odReg.UserFolder -or $odReg.CurrentVersionPath -or (Get-Process OneDrive))
    setup_path = [string]$odSetup
    policy_blocked = ($odPol -eq 1)
}

$lastBootIso = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToString('yyyy-MM-ddTHH:mm:ss') } else { '' }

$payload = [PSCustomObject]@{
    os = [PSCustomObject]@{
        caption = $os.Caption
        build = "$($os.BuildNumber)"
        hostname = $os.CSName
        last_boot = $lastBootIso
        free_ram_kb = [long]$os.FreePhysicalMemory
        total_ram_bytes = [long]$cs.TotalPhysicalMemory
        pagefile_alloc_mb = [long](($pf | Measure-Object AllocatedBaseSize -Sum).Sum)
        pagefile_used_mb = [long](($pf | Measure-Object CurrentUsage -Sum).Sum)
        disk_model = $disk.FriendlyName
        disk_media = if ($disk.MediaType) { $disk.MediaType } else { 'SSD' }
        power_plan = $scheme
        power_plan_guid = $schemeGuid
    }
    volumes = $volumes
    processes = $procs
    services = $svcs
    tasks = $tasks
    appx = $appx
    start_apps = $startApps
    uninstall = $uninstall
    run_keys = $runKeys
    startup_folder = $startupFolder
    onedrive = $onedrive
    gpo_locked = ($gpoVal -eq 1)
    do_mode = $doMode
    wu_svcs = $wuSvcs
    wu_acls = $wuAcls
    wu_pol = $wuPol
}
$payload | ConvertTo-Json -Depth 4 -Compress
"""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        creationflags=creationflags,
        timeout=45,
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise RuntimeError(f"Telemetry sweep failed: {res.stderr.strip()}")
    return json.loads(res.stdout)


def _format_uptime(last_boot_iso):
    if not last_boot_iso:
        return "—", "—"
    try:
        boot_dt = datetime.fromisoformat(last_boot_iso)
        delta = datetime.now() - boot_dt
        days = delta.days
        hours = delta.seconds // 3600
        mins = (delta.seconds % 3600) // 60
        up_str = f"{days}d {hours}h" if days > 0 else f"{hours}h {mins}m"
        return up_str, boot_dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return "—", last_boot_iso[:16]


def _extract_exe_path(raw_cmd):
    if not raw_cmd:
        return ""
    s = raw_cmd.strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        return os.path.expandvars(s[1:end]) if end > 1 else ""
    parts = s.split()
    if not parts:
        return ""
    # Reconstruct path with spaces until .exe
    accum = []
    for p in parts:
        accum.append(p)
        candidate = " ".join(accum)
        if candidate.lower().endswith(".exe"):
            return os.path.expandvars(candidate)
    return os.path.expandvars(parts[0])


def _clean_publisher(raw_pub):
    """Extract readable publisher CN from Appx X.500 subject string."""
    s = (raw_pub or "").strip()
    m = re.search(r"O=([^,]+)", s) or re.search(r"CN=([^,]+)", s)
    pub = (m.group(1) if m else s).strip()
    if len(pub) == 36 and pub.count("-") == 4:
        return "Microsoft Store Publisher"
    return pub[:44] if pub else "Store Publisher"


def _prettify_pkg_name(pkg_name):
    """Turn Appx identifier like '8497DDF3.MyApp' or 'Vendor.AppName' into readable label."""
    parts = [p for p in str(pkg_name or "").split(".") if p]
    if len(parts) >= 2 and re.fullmatch(r"[0-9A-Za-z]{6,12}", parts[0]):
        parts = parts[1:]
    if parts and parts[0].lower() in ("microsoft", "microsoftwindows", "microsoftcorporationii"):
        parts = parts[1:]
    label = " ".join(parts) or str(pkg_name)
    return re.sub(r"([a-z])([A-Z])", r"\1 \2", label).strip()


def _append_windows_update_items(raw, svc_map, tasks, items, action_map):
    """Audit Windows Update services, self-heal Medic lock, and Update Policies."""
    wu_svcs = raw.get("wu_svcs") or {}
    wu_pol = raw.get("wu_pol") or {}
    tracked = ["wuauserv", "UsoSvc", "WaaSMedicSvc"]
    prior_starts = {}
    any_enabled = False
    for sn in tracked:
        st_reg = wu_svcs.get(sn)
        s_info = svc_map.get(sn.lower()) or {}
        if st_reg is None:
            mode_str = (s_info.get("StartMode") or "").lower()
            st_reg = 4 if mode_str == "disabled" else (2 if mode_str.startswith("auto") else 3)
        prior_starts[sn] = int(st_reg)
        if int(st_reg) != 4 or (s_info.get("Status") or "").lower() == "running":
            any_enabled = True

    wu_tasks = [
        (t.get("TaskPath") or "", t.get("TaskName") or "")
        for t in tasks
        if any(k in (t.get("TaskPath") or "").lower() for k in ("windowsupdate", "updateorchestrator", "waasmedic"))
    ]
    perm_locked = (not any_enabled) and (wu_pol.get("no_auto_update") == 1) and len(wu_tasks) == 0

    if perm_locked:
        items.append({
            "id": "upd_perm_status",
            "tab": "svc",
            "g": "upd",
            "type": "WU Lockdown",
            "name": "Windows Update Is Permanently Disabled",
            "tier": "info",
            "sel": False,
            "locked": True,
            "needs_admin": False,
            "note": "wuauserv, UsoSvc & WaaSMedicSvc set to Start=4 with NoAutoUpdate=1 policy active.",
            "what": "Windows Update daemon, Update Orchestrator, WaaSMedic self-heal, and update schedulers are turned off.",
            "why": "Confirmed via Services registry and WindowsUpdate policy keys.",
            "cmd": "# Already permanently disabled — run prior Revert_Changes script to restore updates anytime",
            "rev": "# Already verified",
        })
        return

    pol_reboots_set = (
        wu_pol.get("no_auto_reboot") == 1
        and wu_pol.get("au_options") == 2
        and wu_pol.get("exclude_drivers") == 1
    )
    if not pol_reboots_set:
        items.append({
            "id": "upd_stop_reboots",
            "tab": "svc",
            "g": "upd",
            "type": "Policy",
            "name": "Stop Unexpected Auto-Reboots & Driver Overwrites (Keep Updates Manual)",
            "tier": "warn",
            "sel": False,
            "needs_admin": True,
            "note": "Keeps Windows Update functional on demand while blocking forced restarts and silent driver replacements.",
            "what": "Sets AUOptions=2 (Notify before download), NoAutoRebootWithLoggedOnUsers=1, and ExcludeWUDriversInQualityUpdates=1.",
            "why": "Prevents Windows Update from rebooting mid-session or overwriting tuned NVIDIA/Realtek drivers.",
            "cmd": "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\" /v NoAutoRebootWithLoggedOnUsers /t REG_DWORD /d 1 /f\nreg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\" /v ExcludeWUDriversInQualityUpdates /t REG_DWORD /d 1 /f",
            "rev": "reg delete \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\" /v NoAutoRebootWithLoggedOnUsers /f",
        })
        action_map["upd_stop_reboots"] = {
            "kind": "windows_update_policy",
            "needs_admin": True,
            "locked": False,
            "tier": "warn",
            "name": "Stop Unexpected Auto-Reboots & Driver Overwrites",
        }

    running_list = [sn for sn in tracked if (svc_map.get(sn.lower()) or {}).get("Status", "").lower() == "running"]
    wu_acls = raw.get("wu_acls") or {}
    acl_note = " | ACL check: WaaSMedicSvc locked by TrustedInstaller" if wu_acls.get("WaaSMedicSvc") is False else ""
    live_note = f"Currently active: {', '.join(running_list) if running_list else 'Ready'}{acl_note}"
    items.append({
        "id": "upd_disable_perm",
        "tab": "svc",
        "g": "upd",
        "type": "WU Lockdown",
        "name": "Permanently Disable Windows Update (Services, Medic Self-Heal & Policies)",
        "tier": "warn",
        "sel": False,
        "needs_admin": True,
        "note": f"{live_note} · Also pauses Store app installs & WU Defender definitions until reverted via Revert_Changes.ps1.",
        "what": "Stops & sets Start=4 (Disabled) across wuauserv, UsoSvc, and WaaSMedicSvc, disables WindowsUpdate/UpdateOrchestrator/WaaSMedic scheduled tasks, and locks WindowsUpdate policies (NoAutoUpdate=1).",
        "why": "Stopping wuauserv alone is undone within hours by UsoSvc and WaaSMedicSvc. Locking all three layers prevents automatic reactivation across reboots and preserves exact pre-change Start values in Revert_Changes.ps1.",
        "cmd": "Stop-Service wuauserv,UsoSvc,WaaSMedicSvc -Force\nSet-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\wuauserv','...\\UsoSvc','...\\WaaSMedicSvc' -Name Start -Value 4\nreg add \"...\\WindowsUpdate\\AU\" /v NoAutoUpdate /t REG_DWORD /d 1 /f",
        "rev": "Restores exact prior Start values across wuauserv/UsoSvc/WaaSMedicSvc, re-enables Update tasks, and clears lockdown policies.",
    })
    action_map["upd_disable_perm"] = {
        "kind": "disable_windows_update",
        "prior_starts": prior_starts,
        "tasks": wu_tasks,
        "needs_admin": True,
        "locked": False,
        "tier": "warn",
        "name": "Permanently Disable Windows Update",
    }


def _append_store_app_items(raw, appx_rules, items, action_map):
    """Discover both curated preinstalled bloatware and other removable Store apps cleanly."""
    appx_list = raw.get("appx") or []
    start_map = {}
    for sa in raw.get("start_apps") or []:
        appid = sa.get("AppID") or ""
        sname = (sa.get("Name") or "").strip()
        if "!" in appid and sname:
            fam = appid.split("!", 1)[0].lower()
            start_map.setdefault(fam, sname)

    app_by_name = {}
    for pkg in appx_list:
        pname = pkg.get("Name") or ""
        if pname and pname.lower() not in app_by_name:
            app_by_name[pname.lower()] = pkg

    matched_lower = set()
    a_idx = 0

    def _add_app(pkg, name, pub, cat, tier, note, what, why, winget_id="", hue=210):
        nonlocal a_idx
        a_idx += 1
        aid = f"app_{a_idx}"
        iloc = pkg.get("InstallLocation") or ""
        sz = 0
        if iloc and os.path.exists(iloc):
            sz, _ = _dir_size_bytes(iloc, max_seconds=0.25)
        size_gb = round(max(sz / (1024 ** 3), 0.02), 2)
        pkg_name = pkg.get("Name") or ""
        rev = f"winget install --id {winget_id} --source msstore --accept-package-agreements" if winget_id else "# Can be reinstalled anytime from Microsoft Store"
        items.append({
            "id": aid,
            "tab": "apps",
            "cat": cat,
            "name": name,
            "pub": pub,
            "size": size_gb,
            "tier": tier,
            "sel": tier == "ok",
            "needs_admin": False,
            "letter": (name[:1] or "A").upper(),
            "hue": hue,
            "note": note,
            "what": what,
            "why": why,
            "cmd": f"Get-AppxPackage '{pkg_name}' | Remove-AppxPackage",
            "rev": rev,
        })
        action_map[aid] = {
            "kind": "remove_appx",
            "pkg_name": pkg_name,
            "winget_id": winget_id,
            "needs_admin": False,
            "locked": False,
            "tier": tier,
            "name": name,
        }

    # Pass 1: Curated Windows 10/11 & OEM bloatware catalog
    for rule in appx_rules["apps"]:
        m_low = rule["match"].lower()
        exact = bool(rule.get("exact", False))
        matched_pkg = None
        if exact:
            matched_pkg = app_by_name.get(m_low)
        else:
            for pname_low, pinfo in app_by_name.items():
                if m_low in pname_low:
                    matched_pkg = pinfo
                    break
        if not matched_pkg:
            continue
        matched_lower.add((matched_pkg.get("Name") or "").lower())
        _add_app(
            matched_pkg,
            rule["name"],
            rule["pub"],
            rule["tier"],
            rule["tier"],
            rule.get("note", ""),
            rule["what"],
            rule["why"],
            rule.get("winget_id") or "",
            rule.get("hue", 210),
        )

    # Pass 2: Dynamic discovery of leftover removable Store apps not in protected allowlist
    prot_prefixes = tuple(p.lower() for p in appx_rules.get("protected_prefixes", []))
    for pname_low, pkg in sorted(app_by_name.items()):
        if pname_low in matched_lower:
            continue
        if pkg.get("IsFramework") or pkg.get("IsResourcePackage") or pkg.get("NonRemovable"):
            continue
        if (pkg.get("SignatureKind") or "").lower() == "system":
            continue
        if pname_low.startswith(prot_prefixes):
            continue

        pname = pkg.get("Name") or ""
        fam_low = (pkg.get("PackageFamilyName") or "").lower()
        disp_name = start_map.get(fam_low) or _prettify_pkg_name(pname)
        pub = _clean_publisher(pkg.get("Publisher"))
        _add_app(
            pkg,
            disp_name,
            pub,
            "store",
            "warn",
            f"Detected removable Store package ({pname}). Unchecked by default — review before removing.",
            f"Installed Store / vendor Appx package '{pname}'.",
            "Dynamically discovered non-system Appx package outside OS runtimes, codecs, and hardware control panels.",
            "",
            215,
        )


def run_full_scan():
    """
    Executes read-only diagnostic scan and returns:
      {
        "meta": {...},
        "findings": [...],
        "items": [...],        # Safe UI schema
        "action_map": {...}    # Server-only map of item_id -> trusted action payload
      }
    """
    junk_rules = _load_json("junk_rules.json")
    proc_rules = _load_json("process_rules.json")
    svc_rules = _load_json("service_rules.json")
    appx_rules = _load_json("appx_rules.json")

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_base = pool.submit(_collect_windows_telemetry)
        f_hw = pool.submit(collect_hardware_power_telemetry)
        raw = f_base.result()
        hw_raw = f_hw.result()

    os_info = raw["os"]
    processes = raw.get("processes") or []
    services = raw.get("services") or []
    tasks = raw.get("tasks") or []
    appx_list = raw.get("appx") or []
    uninstall_list = raw.get("uninstall") or []
    run_keys = raw.get("run_keys") or []

    # Disk totals
    total_b, used_b, free_b = shutil.disk_usage("C:\\")
    total_gb = round(total_b / (1024 ** 3), 1)
    used_gb = round(used_b / (1024 ** 3), 1)
    free_gb = round(free_b / (1024 ** 3), 1)

    total_ram_gb = round((os_info.get("total_ram_bytes") or 0) / (1024 ** 3), 2)
    free_ram_gb = round((os_info.get("free_ram_kb") or 0) / (1024 ** 2), 2)
    used_ram_gb = round(max(0.0, total_ram_gb - free_ram_gb), 2)
    pagefile_gb = round((os_info.get("pagefile_used_mb") or 0) / 1024, 2)
    uptime_str, boot_str = _format_uptime(os_info.get("last_boot", ""))

    items = []
    action_map = {}

    running_proc_names = {(p.get("Name") or "").lower().replace(".exe", "") for p in processes}

    # -------------------------------------------------------------------------
    # 1. JUNK: BROWSER, DEV & SYSTEM CACHES
    # -------------------------------------------------------------------------
    known_cache_roots = set()

    for rule in junk_rules["browser_caches"]:
        base = os.path.expandvars(rule["base"])
        if not os.path.exists(base):
            continue
        known_cache_roots.add(os.path.normpath(base).lower())
        target_paths = []
        if rule.get("multi_profile"):
            try:
                for prof in os.scandir(base):
                    if prof.is_dir():
                        for sub in rule["subdirs"]:
                            sp = os.path.join(prof.path, sub)
                            if os.path.exists(sp):
                                target_paths.append(sp)
            except (PermissionError, OSError):
                pass
        else:
            for sub in rule["subdirs"]:
                sp = os.path.join(base, sub)
                if os.path.exists(sp):
                    target_paths.append(sp)

        total_sz = sum(_dir_size_bytes(tp)[0] for tp in target_paths)
        size_gb = round(total_sz / (1024 ** 3), 2)
        if size_gb >= 0.01:
            is_open = rule.get("process_check", "").lower() in running_proc_names
            evid = "Cache — regenerates on demand"
            if is_open:
                evid = f"{rule['process_check']}.exe is open · locked files skipped"
            cmd_preview = "\n".join(
                f'Remove-Item -LiteralPath "{p}\\*" -Recurse -Force -ErrorAction SilentlyContinue'
                for p in target_paths[:3]
            )
            if len(target_paths) > 3:
                cmd_preview += f"\n# ... across {len(target_paths)} profile cache folders"
            item = {
                "id": rule["id"],
                "tab": "junk",
                "g": "browser",
                "name": rule["name"],
                "path": base,
                "size": size_gb,
                "tier": rule["tier"],
                "sel": rule["tier"] == "ok",
                "needs_admin": False,
                "evid": evid,
                "what": rule["what"],
                "why": rule["why"],
                "cmd": cmd_preview,
                "rev": "# Not needed — browser rebuilds cache automatically",
            }
            items.append(item)
            action_map[rule["id"]] = {
                "kind": "clean_cache_dirs",
                "paths": target_paths,
                "needs_admin": False,
                "locked": False,
                "tier": rule["tier"],
                "name": rule["name"],
            }

    for rule in junk_rules["dev_caches"]:
        path = os.path.expandvars(rule["path"])
        if not os.path.exists(path):
            continue
        known_cache_roots.add(os.path.normpath(path).lower())
        sz, _ = _dir_size_bytes(path)
        size_gb = round(sz / (1024 ** 3), 2)
        if size_gb >= 0.01:
            cmd = f'Remove-Item -LiteralPath "{path}\\*" -Recurse -Force -ErrorAction SilentlyContinue'
            items.append({
                "id": rule["id"],
                "tab": "junk",
                "g": "dev",
                "name": rule["name"],
                "path": path,
                "size": size_gb,
                "tier": rule["tier"],
                "sel": rule["tier"] == "ok",
                "needs_admin": False,
                "evid": "Regenerates on demand",
                "what": rule["what"],
                "why": rule["why"],
                "cmd": cmd,
                "rev": "# Not needed — package manager fetches on demand",
            })
            action_map[rule["id"]] = {
                "kind": "clean_cache_dirs",
                "paths": [path],
                "needs_admin": False,
                "locked": False,
                "tier": rule["tier"],
                "name": rule["name"],
            }

    # Multi-volume secondary fixed-drive safe dev caches (e.g. D:\.pnpm-store, D:\.cargo)
    sec_volumes = [v for v in (raw.get("volumes") or []) if (v.get("drive") or "").upper() != "C:"]
    for vol in sec_volumes:
        drv = vol.get("drive") or ""
        if not drv:
            continue
        for sub_name, label, what_txt in (
            (".pnpm-store", "pnpm Store Cache", "Content-addressable pnpm package store on secondary volume."),
            (".cargo", "Rust Cargo Cache", "Cargo crate cache stored on secondary volume."),
            (".gradle", "Gradle Cache", "Gradle dependency cache stored on secondary volume."),
        ):
            vpath = os.path.join(drv + "\\", sub_name)
            if not os.path.exists(vpath):
                continue
            known_cache_roots.add(os.path.normpath(vpath).lower())
            sz, _ = _dir_size_bytes(vpath, max_seconds=1.2)
            size_gb = round(sz / (1024 ** 3), 2)
            if size_gb >= 0.02:
                vid = f"dev_{drv[0].lower()}_{sub_name.strip('.').replace('-', '_')}"
                items.append({
                    "id": vid,
                    "tab": "junk",
                    "g": "dev",
                    "name": f"{label} ({drv})",
                    "path": vpath,
                    "size": size_gb,
                    "tier": "warn",
                    "sel": False,
                    "needs_admin": False,
                    "evid": f"Secondary volume {drv} · regenerates on install",
                    "what": what_txt,
                    "why": "Detected automatically on secondary fixed volume; review before clearing if working offline.",
                    "cmd": f'Remove-Item -LiteralPath "{vpath}\\*" -Recurse -Force -ErrorAction SilentlyContinue',
                    "rev": "# Regenerates automatically on next package install",
                })
                action_map[vid] = {
                    "kind": "clean_cache_dirs",
                    "paths": [vpath],
                    "needs_admin": False,
                    "locked": False,
                    "tier": "warn",
                    "name": f"{label} ({drv})",
                }

    for rule in junk_rules["system_caches"]:
        raw_paths = rule.get("paths") or [rule["path"]]
        exp_paths = [os.path.expandvars(p) for p in raw_paths]
        existing_paths = [p for p in exp_paths if os.path.exists(p)]
        if not existing_paths:
            continue
        age_days = rule.get("min_age_days", 0)
        file_prefixes = rule.get("file_prefixes")
        total_sz = sum(_dir_size_bytes(p, min_age_days=age_days, file_prefixes=file_prefixes)[0] for p in existing_paths)
        size_gb = round(total_sz / (1024 ** 3), 2)
        if size_gb >= 0.01:
            disp_path = existing_paths[0] if len(existing_paths) == 1 else f"{existing_paths[0]} (+{len(existing_paths) - 1} more)"
            if file_prefixes:
                filters = ", ".join(f"{pf}*" for pf in file_prefixes)
                cmd = f'Get-ChildItem -LiteralPath "{existing_paths[0]}" -Filter "{file_prefixes[0]}*" -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue'
                evid = f"Matches {filters} · skips active locks"
            elif age_days > 0:
                cmd = f'Get-ChildItem "{existing_paths[0]}" -Recurse -ErrorAction SilentlyContinue | Where-Object LastWriteTime -lt (Get-Date).AddDays(-{age_days}) | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue'
                evid = f"Files untouched {age_days}+ days"
            elif rule.get("stop_service"):
                svc_n = rule["stop_service"]
                cmd = f'Stop-Service {svc_n} -Force -ErrorAction SilentlyContinue\nRemove-Item -LiteralPath "{existing_paths[0]}\\*" -Recurse -Force\nStart-Service {svc_n}'
                evid = "Completed update payloads"
            else:
                cmd = "\n".join(f'Remove-Item -LiteralPath "{p}\\*" -Recurse -Force -ErrorAction SilentlyContinue' for p in existing_paths[:2])
                evid = "Required by MSI repair" if "Package Cache" in rule["name"] else "Safe cache cleanup"

            items.append({
                "id": rule["id"],
                "tab": "junk",
                "g": "sys",
                "name": rule["name"],
                "path": disp_path,
                "size": size_gb,
                "tier": rule["tier"],
                "sel": rule["tier"] == "ok",
                "needs_admin": bool(rule.get("needs_admin", False)),
                "evid": evid,
                "what": rule["what"],
                "why": rule["why"],
                "cmd": cmd,
                "rev": "# Not needed — caches regenerate if required",
            })
            action_map[rule["id"]] = {
                "kind": "clean_system_cache",
                "paths": existing_paths,
                "file_prefixes": file_prefixes or [],
                "min_age_days": age_days,
                "stop_service": rule.get("stop_service", ""),
                "needs_admin": bool(rule.get("needs_admin", False)),
                "locked": False,
                "tier": rule["tier"],
                "name": rule["name"],
            }

    # -------------------------------------------------------------------------
    # 1B. DYNAMIC ABANDONED LEFTOVER / ORPHAN HUNTER
    # -------------------------------------------------------------------------
    owned_tokens = set()
    owned_paths = set()
    # Include PATH binaries (e.g., choco, winget, python, git, tools)
    for pe in os.environ.get("PATH", "").split(os.pathsep):
        if pe.strip():
            owned_paths.add(os.path.normpath(pe.strip()).lower())

    for u in uninstall_list:
        dn = (u.get("DisplayName") or "").lower()
        pub = (u.get("Publisher") or "").lower()
        loc = (u.get("InstallLocation") or "").strip('"').lower()
        for tok in re.findall(r"[a-z0-9]{2,}", dn + " " + pub):
            if tok not in ("the", "for", "and", "inc", "llc", "corp", "corporation", "windows", "app", "update", "setup", "runtime", "microsoft", "in", "on", "to", "of", "by", "x86", "x64"):
                owned_tokens.add(tok)
        if loc:
            owned_paths.add(os.path.normpath(loc))

    for ax in appx_list:
        for tok in re.findall(r"[a-z0-9]{4,}", (ax.get("Name") or "").lower()):
            if tok not in ("microsoft", "windows", "desktop", "client", "runtime", "store", "shell"):
                owned_tokens.add(tok)

    for sv in services:
        for tok in re.findall(r"[a-z0-9]{3,}", (sv.get("Name") or "").lower()):
            owned_tokens.add(tok)
        spn = _extract_exe_path(sv.get("PathName") or "")
        if spn:
            owned_paths.add(os.path.dirname(spn).lower())

    for rk in run_keys:
        rxe = _extract_exe_path(rk.get("Value") or "")
        if rxe and os.path.exists(rxe):
            owned_paths.add(os.path.dirname(rxe).lower())

    for p in processes:
        ep = (p.get("ExecutablePath") or "").lower()
        if ep:
            owned_paths.add(os.path.dirname(ep))

    protected_pf = set(junk_rules["protected_vendor_dirs"])
    protected_ad = set(junk_rules["protected_appdata_dirs"])

    scan_roots = [
        (r"C:\Program Files", True, protected_pf),
        (r"C:\Program Files (x86)", True, protected_pf),
        (r"C:\ProgramData", True, protected_pf),
        (os.path.expandvars(r"%LOCALAPPDATA%"), False, protected_ad),
        (os.path.expandvars(r"%APPDATA%"), False, protected_ad),
    ]
    for vol in sec_volumes:
        drv = vol.get("drive") or ""
        if drv:
            for sub in ("Program Files", "Program Files (x86)", "Apps"):
                sp = os.path.join(drv + "\\", sub)
                if os.path.exists(sp):
                    scan_roots.append((sp, False, protected_pf))

    orphan_idx = 0
    seen_orphan_paths = set()
    for base_dir, needs_admin, ignore_set in scan_roots:
        if not os.path.exists(base_dir):
            continue
        try:
            for entry in os.scandir(base_dir):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                fname = entry.name
                fl = fname.lower()
                if fl in ignore_set or fl.startswith(".") or fl.startswith("regid."):
                    continue
                norm_p = os.path.normpath(entry.path).lower()
                if norm_p in seen_orphan_paths or norm_p in known_cache_roots:
                    continue
                # Skip if exact path or child is owned by an installed program, service, PATH, or running proc
                if any(op == norm_p or op.startswith(norm_p + "\\") for op in owned_paths):
                    continue
                # Skip if folder name matches an installed token
                folder_tokens = [t for t in re.findall(r"[a-z0-9]{2,}", fl) if t not in ("app", "apps", "soft", "inc", "tech", "updater", "installer")]
                if any(t in owned_tokens for t in folder_tokens):
                    continue
                # Skip known active browser/updater/CLI folders
                if any(skip in fl for skip in ("google", "mozilla", "opera", "brave", "python", "git", "vscode", "code", "antigravity", "agy", "bitwarden", "proton", "everything", "wireshark", "winrar", "7-zip", "videolan", "vlc", "libreoffice", "notion", "obsidian", "discord", "spotify", "telegram", "npm", "pip", "uv", "yarn", "electron", "node-gyp", "copilot")):
                    continue

                sz, newest_ts = _dir_size_bytes(entry.path, max_seconds=0.8)
                size_gb = round(sz / (1024 ** 3), 2)
                if size_gb < 0.02:
                    continue

                seen_orphan_paths.add(norm_p)
                orphan_idx += 1
                oid = f"orphan_{orphan_idx}"
                sens_files = _check_sensitive_files(entry.path)
                last_mod = datetime.fromtimestamp(newest_ts).strftime("%b %Y") if newest_ts else "Unknown date"
                # System-level orphans without exact match default to 'warn' unless verified safe
                if sens_files or needs_admin:
                    tier = "warn"
                    evid = f"No uninstall entry · {'contains ' + ', '.join(sens_files) if sens_files else 'review system folder before deleting'}"
                    why = "No matching installer was found in the Uninstall Registry. Verify this folder is not used by portable tools or license files before removing (moves to Recycle Bin)."
                else:
                    tier = "ok"
                    evid = f"No uninstall entry · last modified {last_mod}"
                    why = "Windows Uninstall Registry and running services show no installed application owning this directory. Spidown sends deletions to the Recycle Bin for 30-day recovery."

                items.append({
                    "id": oid,
                    "tab": "junk",
                    "g": "orphan",
                    "name": f"{fname} leftover data",
                    "path": entry.path,
                    "size": size_gb,
                    "tier": tier,
                    "sel": tier == "ok",
                    "needs_admin": needs_admin,
                    "evid": evid,
                    "what": f"Abandoned folder ({size_gb:.2f} GB) in {os.path.basename(base_dir)} without an active Uninstall entry.",
                    "why": why,
                    "cmd": f'# Moves to Recycle Bin (30-day recovery)\nRemove-Item -LiteralPath "{entry.path}" -Recurse -Force',
                    "rev": "# Restorable from Windows Recycle Bin",
                })
                action_map[oid] = {
                    "kind": "delete_orphan_dir",
                    "path": entry.path,
                    "needs_admin": needs_admin,
                    "locked": False,
                    "tier": tier,
                    "name": f"{fname} leftover data",
                }
        except (PermissionError, OSError):
            pass

    # -------------------------------------------------------------------------
    # 2. RAM & PARENT -> CHILD PROCESS ATTRIBUTION
    # -------------------------------------------------------------------------
    proc_by_pid = {p["ProcessId"]: p for p in processes if p.get("ProcessId") is not None}
    children_map = {}
    for p in processes:
        ppid = p.get("ParentProcessId")
        if ppid is not None:
            children_map.setdefault(ppid, []).append(p)

    captured_ram_pids = set()
    for rule in proc_rules["process_groups"]:
        host_set = {h.lower() for h in rule["host_names"]}
        matched_hosts = [p for p in processes if (p.get("Name") or "").lower() in host_set]
        if not matched_hosts:
            continue

        total_bytes = 0
        kids_list = []
        seen_pids = set()

        for hp in matched_hosts:
            pid = hp["ProcessId"]
            if pid not in seen_pids:
                seen_pids.add(pid)
                ws = hp.get("WorkingSetSize") or 0
                total_bytes += ws
                kids_list.append([f"{hp.get('Name')} · PID {pid}", round(ws / (1024 ** 2), 1)])

            if rule.get("include_children"):
                child_filter = (rule.get("child_filter") or "").lower()
                # BFS down 2 levels (SearchHost -> msedgewebview2 -> renderer children)
                queue = list(children_map.get(pid, []))
                visited_lvl = 0
                while queue and visited_lvl < 30:
                    cp = queue.pop(0)
                    visited_lvl += 1
                    cpid = cp["ProcessId"]
                    cname = cp.get("Name") or ""
                    if cpid in seen_pids:
                        continue
                    if not child_filter or cname.lower() == child_filter:
                        seen_pids.add(cpid)
                        cws = cp.get("WorkingSetSize") or 0
                        total_bytes += cws
                        kids_list.append([f"{cname} · PID {cpid}", round(cws / (1024 ** 2), 1)])
                        queue.extend(children_map.get(cpid, []))

        ram_mb = round(total_bytes / (1024 ** 2))
        if ram_mb < 5:
            continue

        captured_ram_pids.update(seen_pids)
        locked = bool(rule.get("locked", False))
        # Sort kids descending by RAM and only expand when >1 process
        kids_list.sort(key=lambda x: -x[1])
        item_obj = {
            "id": rule["id"],
            "tab": "ram",
            "g": "actionable",
            "name": rule["name"],
            "ram": ram_mb,
            "tier": rule["tier"],
            "sel": (rule["tier"] == "ok" and not locked),
            "locked": locked,
            "needs_admin": bool(rule.get("needs_admin", False)),
            "note": rule.get("note", ""),
            "what": rule["what"],
            "why": rule["why"],
            "cmd": rule["cmd_preview"],
            "rev": rule["rev_preview"],
        }
        if len(kids_list) > 1:
            item_obj["kids"] = kids_list
        items.append(item_obj)
        action_map[rule["id"]] = {
            "kind": "process_action",
            "cmd_id": rule.get("cmd_id", ""),
            "needs_admin": bool(rule.get("needs_admin", False)),
            "locked": locked,
            "tier": rule["tier"],
            "name": rule["name"],
        }

    # Uncategorized heavy active process families (strictly read-only visibility)
    core_os_procs = {
        "system", "idle", "memory compression", "registry", "csrss.exe", "smss.exe",
        "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "fontdrvhost.exe",
        "dwm.exe", "svchost.exe", "sihost.exe", "explorer.exe", "taskhostw.exe",
        "ctfmon.exe", "runtimebroker.exe", "securityhealthservice.exe", "sppsvc.exe", "wmiprvse.exe",
    }
    by_proc_family = {}
    for p in processes:
        pid = p.get("ProcessId")
        pname = p.get("Name") or ""
        pl = pname.lower()
        if pid in captured_ram_pids or not pl or pl in core_os_procs:
            continue
        by_proc_family.setdefault(pname, []).append(p)

    heavy_families = []
    for pname, plist in by_proc_family.items():
        tot_b = sum(x.get("WorkingSetSize") or 0 for x in plist)
        mb = round(tot_b / (1024 ** 2))
        if mb >= 85:
            heavy_families.append((mb, pname, plist))
    heavy_families.sort(key=lambda x: -x[0])

    for idx, (mb, pname, plist) in enumerate(heavy_families[:6], start=1):
        kids = sorted([[f"{pname} · PID {x.get('ProcessId')}", round((x.get("WorkingSetSize") or 0) / (1024 ** 2), 1)] for x in plist], key=lambda k: -k[1])
        disp = pname[:-4] if pname.lower().endswith(".exe") else pname
        obj = {
            "id": f"ram_live_{idx}",
            "tab": "ram",
            "g": "live",
            "name": f"{disp} ({len(plist)} active process{'es' if len(plist) > 1 else ''})",
            "ram": mb,
            "tier": "info",
            "sel": False,
            "locked": True,
            "needs_admin": False,
            "note": "Read-only active memory footprint — never terminated automatically.",
            "what": f"Live working-set RAM across {len(plist)} running {pname} instance(s).",
            "why": "Displayed for full per-app memory visibility alongside Windows background hogs.",
            "cmd": "# Read-only telemetry row — close this app normally when finished using it",
            "rev": "# —",
        }
        if len(kids) > 1:
            obj["kids"] = kids[:12]
        items.append(obj)

    # -------------------------------------------------------------------------
    # 3. SERVICES, SCHEDULED TASKS, TWEAKS & PROTECTED ALLOWLIST
    # -------------------------------------------------------------------------
    svc_map = {(s.get("Name") or "").lower(): s for s in services}

    for rule in svc_rules["services"]:
        names = rule.get("service_names") or [rule["service_name"]]
        active_targets = []
        prior_modes = {}
        for sn in names:
            s_info = svc_map.get(sn.lower())
            if not s_info:
                continue
            start_mode = (s_info.get("StartMode") or "").lower()
            state_str = (s_info.get("Status") or "").lower()
            # Special case: DoSvc is already tuned if Manual + Stopped + DODownloadMode == 0
            if sn.lower() == "dosvc" and raw.get("do_mode") == 0 and start_mode == "manual" and state_str != "running":
                continue
            if start_mode != "disabled" or state_str == "running":
                active_targets.append(sn)
                prior_modes[sn] = s_info.get("StartMode") or "Manual"
        if not active_targets:
            continue

        if len(active_targets) == 1:
            sn = active_targets[0]
            cmd = f"Stop-Service '{sn}' -Force -ErrorAction SilentlyContinue\nSet-Service '{sn}' -StartupType Disabled"
            rev = f"Set-Service '{sn}' -StartupType {prior_modes.get(sn, 'Manual')}"
        else:
            joined = ",".join(f"'{x}'" for x in active_targets)
            cmd = f"foreach ($s in @({joined})) {{ Stop-Service $s -Force -ErrorAction SilentlyContinue; Set-Service $s -StartupType Disabled }}"
            rev = f"foreach ($s in @({joined})) {{ Set-Service $s -StartupType Manual }}"

        items.append({
            "id": rule["id"],
            "tab": "svc",
            "g": rule["g"],
            "type": "Service",
            "name": rule["name"],
            "tier": rule["tier"],
            "sel": rule["tier"] == "ok",
            "needs_admin": True,
            "note": rule.get("note", ""),
            "what": rule["what"],
            "why": rule["why"],
            "cmd": cmd,
            "rev": rev,
        })
        action_map[rule["id"]] = {
            "kind": "disable_services",
            "service_names": active_targets,
            "prior_start_modes": prior_modes,
            "needs_admin": True,
            "locked": False,
            "tier": rule["tier"],
            "name": rule["name"],
        }

    for rule in svc_rules["scheduled_tasks"]:
        matched_tasks = []
        for t in tasks:
            tn = t.get("TaskName") or ""
            tp = t.get("TaskPath") or ""
            if "match" in rule and tn == rule["match"]:
                matched_tasks.append((tp, tn))
            elif "match_any" in rule and tn in rule["match_any"]:
                matched_tasks.append((tp, tn))
            elif "match_path" in rule and rule["match_path"].lower() in tp.lower():
                matched_tasks.append((tp, tn))
            elif "match_prefix" in rule and tn.startswith(rule["match_prefix"]):
                matched_tasks.append((tp, tn))
            elif "match_any_prefix" in rule and any(tn.startswith(pre) for pre in rule["match_any_prefix"]):
                matched_tasks.append((tp, tn))

        if not matched_tasks:
            continue

        cmd = "\n".join(f'Disable-ScheduledTask -TaskPath "{tp}" -TaskName "{tn}" -ErrorAction SilentlyContinue' for tp, tn in matched_tasks[:4])
        if len(matched_tasks) > 4:
            cmd += f"\n# ... ({len(matched_tasks)} tasks total)"
        rev = "\n".join(f'Enable-ScheduledTask -TaskPath "{tp}" -TaskName "{tn}" -ErrorAction SilentlyContinue' for tp, tn in matched_tasks[:4])

        items.append({
            "id": rule["id"],
            "tab": "svc",
            "g": rule["g"],
            "type": "Task",
            "name": f"{rule['name']} ({len(matched_tasks)})",
            "tier": rule["tier"],
            "sel": rule["tier"] == "ok",
            "needs_admin": True,
            "note": rule.get("note", ""),
            "what": rule["what"],
            "why": rule["why"],
            "cmd": cmd,
            "rev": rev,
        })
        action_map[rule["id"]] = {
            "kind": "disable_tasks",
            "tasks": matched_tasks,
            "needs_admin": True,
            "locked": False,
            "tier": rule["tier"],
            "name": rule["name"],
        }

    # Startup Run keys (HKCU + HKLM, checking StartupApproved & executable path)
    st_idx = 0
    for rk in run_keys:
        rname = rk.get("Name") or ""
        rval = rk.get("Value") or ""
        scope = rk.get("Scope") or "HKCU"
        is_disabled = bool(rk.get("Disabled", False))
        rl = rname.lower()
        if rl in ("securityhealth", "rtkauduservice"):
            continue
        exe_path = _extract_exe_path(rval)
        is_missing = bool(exe_path) and not os.path.exists(exe_path)
        if is_disabled and not is_missing:
            continue
        st_idx += 1
        sid = f"st_{st_idx}"
        reg_root = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" if scope == "HKCU" else "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
        if is_missing:
            tier = "ok"
            disp_name = f"{rname} (Orphaned startup key)"
            what = f"Dead {scope} startup entry pointing to missing file: {exe_path}"
            why = "The executable no longer exists on disk. Removing dead Run keys speeds up logon checks cleanly."
        else:
            tier = "warn" if scope == "HKLM" or "everything" in rl else "ok"
            disp_name = f"{rname} ({scope} autostart)"
            what = f"Auto-launches `{rval}` on Windows logon."
            why = "Removing autostart does not uninstall the app — you can still launch it normally whenever needed."

        cmd = f'Remove-ItemProperty -Path "{reg_root}" -Name "{rname}" -ErrorAction SilentlyContinue'
        rev = f'New-ItemProperty -Path "{reg_root}" -Name "{rname}" -Value "{rval.replace(chr(34), "`" + chr(34))}" -PropertyType String -Force'
        items.append({
            "id": sid,
            "tab": "svc",
            "g": "startup",
            "type": "Startup",
            "name": disp_name,
            "tier": tier,
            "sel": is_missing,
            "needs_admin": scope == "HKLM",
            "note": "" if is_missing else f"Path: {exe_path or rval}",
            "what": what,
            "why": why,
            "cmd": cmd,
            "rev": rev,
        })
        action_map[sid] = {
            "kind": "remove_startup_key",
            "scope": scope,
            "reg_name": rname,
            "reg_value": rval,
            "needs_admin": scope == "HKLM",
            "locked": False,
            "tier": tier,
            "name": disp_name,
        }

    # Shell Startup Folder shortcuts (.lnk / files + StartupApproved\StartupFolder)
    sf_idx = 0
    for sf in raw.get("startup_folder") or []:
        if sf.get("Disabled"):
            continue
        sf_path = sf.get("Path") or ""
        sf_name = sf.get("Name") or ""
        sf_scope = sf.get("Scope") or "HKCU"
        sf_tgt = sf.get("Target") or ""
        if not sf_path or not os.path.exists(sf_path):
            continue
        is_broken = bool(sf_tgt) and not os.path.exists(sf_tgt)
        sf_idx += 1
        sfid = f"stf_{sf_idx}"
        tier = "ok" if is_broken else "warn"
        disp = f"{sf_name} (Broken Startup shortcut)" if is_broken else f"{sf_name} ({sf_scope} Startup Folder)"
        items.append({
            "id": sfid,
            "tab": "svc",
            "g": "startup",
            "type": "Startup Folder",
            "name": disp,
            "tier": tier,
            "sel": is_broken,
            "needs_admin": sf_scope == "HKLM",
            "note": f"Target missing: {sf_tgt}" if is_broken else f"Shortcut: {sf_path}",
            "what": f"Startup Folder shortcut launching `{sf_tgt or sf_name}` at Windows logon.",
            "why": "Moves shortcut safely to Recycle Bin instead of permanently deleting.",
            "cmd": f'Remove-Item -LiteralPath "{sf_path}" -Force',
            "rev": "# Restorable from Windows Recycle Bin",
        })
        action_map[sfid] = {
            "kind": "remove_startup_shortcut",
            "path": sf_path,
            "needs_admin": sf_scope == "HKLM",
            "locked": False,
            "tier": tier,
            "name": disp,
        }

    od_info = raw.get("onedrive") or {}
    edge_installed_any = any(
        os.path.exists(os.path.expandvars(p))
        for p in (
            r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
            r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
        )
    )

    # Registry / System tweaks (only surface if not already configured)
    import winreg
    for tw in svc_rules["tweaks"]:
        if tw["id"] == "tw_edge_sidebar" and not edge_installed_any:
            continue
        if tw["id"] == "tw_onedrive_purge":
            if not od_info.get("installed") or od_info.get("policy_blocked") or not od_info.get("setup_path"):
                continue
        if tw["id"] == "tw_hibernate":
            hiber_path = r"C:\hiberfil.sys"
            if not os.path.exists(hiber_path):
                continue
            h_gb = round(os.path.getsize(hiber_path) / (1024 ** 3), 2)
            items.append({
                "id": tw["id"],
                "tab": "svc",
                "g": tw["g"],
                "type": tw["type"],
                "name": tw["name"],
                "size": h_gb,
                "tier": tw["tier"],
                "sel": False,
                "needs_admin": True,
                "note": tw.get("note", ""),
                "what": tw["what"],
                "why": tw["why"],
                "cmd": tw["cmd_preview"],
                "rev": tw["rev_preview"],
            })
            action_map[tw["id"]] = {
                "kind": "system_tweak",
                "cmd_id": tw["cmd_id"],
                "needs_admin": True,
                "locked": False,
                "tier": tw["tier"],
                "name": tw["name"],
            }
        elif tw["id"] == "tw_power_perf":
            cur_plan = (os_info.get("power_plan") or "").lower()
            cur_guid = os_info.get("power_plan_guid") or "381b4222-f694-41f0-9685-ff5bb260df2e"
            if "high performance" in cur_plan or "ultimate" in cur_plan:
                continue
            rev_cmd = f"powercfg /setactive {cur_guid}"
            items.append({
                "id": tw["id"],
                "tab": "svc",
                "g": tw["g"],
                "type": tw["type"],
                "name": tw["name"],
                "tier": tw["tier"],
                "sel": False,
                "needs_admin": bool(tw.get("needs_admin", False)),
                "note": f"Currently active: {os_info.get('power_plan') or 'Balanced'} · {tw.get('note', '')}",
                "what": tw["what"],
                "why": tw["why"],
                "cmd": tw["cmd_preview"],
                "rev": rev_cmd,
            })
            action_map[tw["id"]] = {
                "kind": "system_tweak",
                "cmd_id": tw["cmd_id"],
                "prior_scheme_guid": cur_guid,
                "needs_admin": bool(tw.get("needs_admin", False)),
                "locked": False,
                "tier": tw["tier"],
                "name": tw["name"],
            }
        else:
            already_done = False
            chk = tw.get("check_reg")
            if chk:
                hive = winreg.HKEY_CURRENT_USER if chk[0] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
                try:
                    with winreg.OpenKey(hive, chk[1]) as k:
                        val, _ = winreg.QueryValueEx(k, chk[2])
                        if str(val).lower() == str(chk[3]).lower():
                            already_done = True
                except OSError:
                    pass
            if not already_done:
                items.append({
                    "id": tw["id"],
                    "tab": "svc",
                    "g": tw["g"],
                    "type": tw["type"],
                    "name": tw["name"],
                    "tier": tw["tier"],
                    "sel": tw["tier"] == "ok",
                    "needs_admin": bool(tw.get("needs_admin", False)),
                    "note": tw.get("note", ""),
                    "what": tw["what"],
                    "why": tw["why"],
                    "cmd": tw["cmd_preview"],
                    "rev": tw["rev_preview"],
                })
                action_map[tw["id"]] = {
                    "kind": "system_tweak",
                    "cmd_id": tw["cmd_id"],
                    "needs_admin": bool(tw.get("needs_admin", False)),
                    "locked": False,
                    "tier": tw["tier"],
                    "name": tw["name"],
                }

    _append_windows_update_items(raw, svc_map, tasks, items, action_map)

    # Protected allowlist (ALWAYS rendered locked!)
    for pr in svc_rules["protected"]:
        items.append({
            "id": pr["id"],
            "tab": "svc",
            "g": "prot",
            "type": pr["type"],
            "name": pr["name"],
            "tier": "bad",
            "sel": False,
            "locked": True,
            "needs_admin": False,
            "what": pr["what"],
            "why": pr["why"],
            "cmd": "# BLOCKED — Hard-locked protected allowlist",
            "rev": "# —",
        })

    # -------------------------------------------------------------------------
    # 4. STORE APPS & PREINSTALLED BLOATWARE (`apps` tab)
    # -------------------------------------------------------------------------
    _append_store_app_items(raw, appx_rules, items, action_map)

    # -------------------------------------------------------------------------
    # 5. DEEP HARDWARE, POWER, DUAL-GPU & HIDDEN SETTINGS (`power` tab)
    # -------------------------------------------------------------------------
    hw_res = build_hardware_power_section(raw, hw_raw, os_info)
    items.extend(hw_res["items"])
    action_map.update(hw_res["action_map"])
    hw_meta = hw_res["hardware"]

    # -------------------------------------------------------------------------
    # 6. COMPUTE LIVE HEALTH SCORE & TOP FINDINGS
    # -------------------------------------------------------------------------
    rec_disk = sum(i.get("size", 0) for i in items if not i.get("locked") and i.get("tier") != "info")
    rec_ram = sum(i.get("ram", 0) for i in items if not i.get("locked") and i.get("tier") != "info")
    bloat_svcs = len([i for i in items if i["tab"] == "svc" and not i.get("locked")])
    bloat_apps = len([i for i in items if i["tab"] == "apps"])

    # Score out of 100 based on free space, RAM headroom, clutter, and S0/GPU posture
    score = 96
    score -= min(22, int(rec_disk * 1.5))
    score -= min(22, int(rec_ram / 40))
    score -= min(18, bloat_svcs * 2)
    score -= min(12, bloat_apps * 2)
    if hw_meta.get("is_laptop") and hw_meta["sleep"].get("s0_idle") and not hw_meta["sleep"].get("standby_shield_active"):
        score -= 8
    if hw_meta.get("is_dual_gpu") and not hw_meta.get("gpu_powersave_routing"):
        score -= 5
    if free_gb / max(total_gb, 1) < 0.20:
        score -= 10
    health_score = max(25, min(98, score))

    top_ram_item = max([i for i in items if i.get("ram") and not i.get("locked")], key=lambda x: x["ram"], default=None)
    top_live_item = max([i for i in items if i.get("g") == "live"], key=lambda x: x.get("ram", 0), default=None)
    top_orphan = max([i for i in items if i.get("g") == "orphan"], key=lambda x: x.get("size", 0), default=None)

    findings = []
    if top_orphan:
        findings.append({
            "goto": "junk",
            "icon": "trash-2",
            "cls": "warn",
            "title": f"{top_orphan['size']:.2f} GB of dead {top_orphan['name'].replace(' leftover data','')}",
            "sub": f"{top_orphan['path']} — {top_orphan['evid']}",
        })
    elif rec_disk > 0:
        findings.append({
            "goto": "junk",
            "icon": "trash-2",
            "cls": "acc",
            "title": f"{rec_disk:.2f} GB of browser, dev & system caches",
            "sub": "Orphan scan clean! Clear caches anytime for instant disk recovery.",
        })
    else:
        findings.append({
            "goto": "junk",
            "icon": "check-circle",
            "cls": "ok",
            "title": "Zero orphaned leftovers or heavy caches found",
            "sub": "Your AppData & Program Files match installed programs cleanly.",
        })

    if top_ram_item:
        findings.append({
            "goto": "ram",
            "icon": "cpu",
            "cls": "red",
            "title": f"{top_ram_item['name']} = {top_ram_item['ram']} MB RAM",
            "sub": top_ram_item.get("note") or top_ram_item["what"],
        })
    elif top_live_item:
        findings.append({
            "goto": "ram",
            "icon": "cpu",
            "cls": "ok",
            "title": f"Background bloat clean · Largest app: {top_live_item['name']} ({top_live_item['ram']} MB)",
            "sub": "No bloated WebView2 search hosts or Widgets preloads running. Open active telemetry in RAM tab.",
        })
    else:
        findings.append({
            "goto": "ram",
            "icon": "check-circle",
            "cls": "ok",
            "title": "Background RAM hogs are completely clean",
            "sub": "No bloated WebView2 search hosts or Widgets preloads detected.",
        })

    if bloat_svcs > 0:
        findings.append({
            "goto": "svc",
            "icon": "activity",
            "cls": "acc",
            "title": f"{bloat_svcs} services, tasks & startups can be tuned",
            "sub": "Telemetry, updaters & autostarts with plain-English safety explanations",
        })
    else:
        findings.append({
            "goto": "svc",
            "icon": "shield-check",
            "cls": "ok",
            "title": "Telemetry services & scheduled tasks already optimized",
            "sub": "Protected OS services remain hard-locked on the allowlist.",
        })

    safe_apps = len([i for i in items if i["tab"] == "apps" and i.get("tier") == "ok"])
    if bloat_apps > 0:
        title_txt = (
            f"{safe_apps} preinstalled bloat + {bloat_apps - safe_apps} reviewable Store apps"
            if safe_apps and bloat_apps > safe_apps
            else (f"{safe_apps} preinstalled bloat apps ready to remove" if safe_apps else f"{bloat_apps} optional Store apps available to review")
        )
        findings.append({
            "goto": "apps",
            "icon": "package",
            "cls": "warn",
            "title": title_txt,
            "sub": "Includes consumer-app reinstall lock and optional Provisioned OS image cleanup",
        })
    else:
        findings.append({
            "goto": "apps",
            "icon": "shield-check",
            "cls": "ok",
            "title": "Store bloatware completely removed",
            "sub": "Group Policy consumer-app lock " + ("is ACTIVE" if raw.get("gpo_locked") else "is ready to enable"),
        })

    # Top RAM consumer string for pulse card (prefer actionable hog, else largest live family)
    if top_ram_item:
        top_consumer_str = f"{top_ram_item['name']} ({top_ram_item['ram']} MB)"
    elif top_live_item:
        top_consumer_str = f"{top_live_item['name'].split(' (')[0]} ({top_live_item['ram']} MB)"
    else:
        top_consumer_str = "Balanced"

    return {
        "meta": {
            "os": os_info.get("caption") or "Windows",
            "hostname": os_info.get("hostname") or "PC",
            "build": os_info.get("build") or "",
            "uptime": uptime_str,
            "boot_time": boot_str,
            "power_plan": os_info.get("power_plan") or "Balanced",
            "health_score": health_score,
            "gpo_locked": bool(raw.get("gpo_locked", False)),
            "hardware": hw_meta,
            "disk": {
                "model": os_info.get("disk_model") or "Local Disk",
                "media": os_info.get("disk_media") or "SSD",
                "total_gb": total_gb,
                "used_gb": used_gb,
                "free_gb": free_gb,
                "pct": round(used_gb / max(total_gb, 1) * 100),
            },
            "volumes": raw.get("volumes") or [],
            "ram": {
                "total_gb": total_ram_gb,
                "used_gb": used_ram_gb,
                "free_gb": free_ram_gb,
                "pct": round(used_ram_gb / max(total_ram_gb, 1) * 100),
                "pagefile_gb": pagefile_gb,
                "top_consumer": top_consumer_str,
            },
            "counts": {
                "processes": len(processes),
                "tasks": len(tasks),
                "appx": len(appx_list),
            },
        },
        "findings": findings,
        "hidden_insights": hw_res["hidden_insights"],
        "items": items,
        "action_map": action_map,
    }


if __name__ == "__main__":
    data = run_full_scan()
    print(f"Scan OK -> OS: {data['meta']['os']} | Host: {data['meta']['hostname']} | Health: {data['meta']['health_score']}")
    print(f"Disk: {data['meta']['disk']['free_gb']}/{data['meta']['disk']['total_gb']} GB free | RAM: {data['meta']['ram']['used_gb']}/{data['meta']['ram']['total_gb']} GB")
    print(f"Found {len(data['items'])} total items across tabs:")
    for t in ("junk", "ram", "svc", "apps"):
        cnt = len([i for i in data["items"] if i["tab"] == t])
        print(f"  - {t}: {cnt} items")
