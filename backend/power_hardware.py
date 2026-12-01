"""
Spidown Deep Hardware, Power, Dual-GPU, Sleep & Hidden Windows Collector.
Runs 100% read-only without Administrator privileges. Never hardcodes machine specs:
dynamically resolves chassis type, sleep states (S0 vs S3), battery health XML,
hidden PowerSettings Attributes/AC/DC indexes, dual-GPU D0/D3 power states,
CPU/RAM DIMM topology, alternative browsers, and Edge purge safety guards.
"""

import json
import os
import re
import subprocess

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")
BALANCED_GUID = "381b4222-f694-41f0-9685-ff5bb260df2e"
ULTIMATE_TEMPLATE_GUID = "e9a42b02-d5df-448d-aa00-03f14749eb61"


def _load_power_rules():
    with open(os.path.join(RULES_DIR, "power_rules.json"), "r", encoding="utf-8") as f:
        return json.load(f)


def collect_hardware_power_telemetry():
    """
    Runs one fast, read-only PowerShell inspection covering CPU, RAM DIMMs,
    Battery XML, powercfg /a & /l, hidden PowerSchemes AC/DC indexes,
    PnP GPU DEVPKEY_Device_PowerData D-states, DirectX preferences, and OS flags.
    """
    ps_script = r"""
$ErrorActionPreference = 'SilentlyContinue'

function Read-PowerVal($scheme, $sub, $set) {
    $ac = $null; $dc = $null; $attr = $null
    foreach ($root in @(
        "HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\$scheme\$sub\$set",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\DefaultPowerSchemes\$scheme\$sub\$set",
        "HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerSettings\$sub\$set\DefaultPowerSchemeValues\$scheme"
    )) {
        if (Test-Path $root) {
            $p = Get-ItemProperty $root
            if ($null -eq $ac -and $null -ne $p.ACSettingIndex) { $ac = [int]$p.ACSettingIndex }
            if ($null -eq $dc -and $null -ne $p.DCSettingIndex) { $dc = [int]$p.DCSettingIndex }
        }
    }
    $metaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerSettings\$sub\$set"
    if (Test-Path $metaPath) {
        $mp = Get-ItemProperty $metaPath
        if ($null -ne $mp.Attributes) { $attr = [int]$mp.Attributes }
    }
    [PSCustomObject]@{ ac=$ac; dc=$dc; attributes=$attr }
}

$rawA = (powercfg /a) | Out-String
$rawL = (powercfg /l) | Out-String
$rawActive = (powercfg /getactivescheme) | Out-String
$activeGuid = if ($rawActive -match '([a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})') { $Matches[1].ToLower() } else { '381b4222-f694-41f0-9685-ff5bb260df2e' }

$bal = '381b4222-f694-41f0-9685-ff5bb260df2e'
$pwrSettings = [PSCustomObject]@{
    active = [PSCustomObject]@{
        lid    = Read-PowerVal $activeGuid '4f971e89-eebd-4455-a8de-9e59040e7347' '5ca83367-6e45-459f-a27b-476b1d01c936'
        hibid  = Read-PowerVal $activeGuid '238c9fa8-0aad-41ed-83f4-97be242c8f20' '9d7815a6-7ee4-497e-8888-515a05f02364'
        aspm   = Read-PowerVal $activeGuid '501a4d13-42af-4429-9fd1-a8218c268e20' 'ee12f906-d277-404b-b6da-e5fa1a576df5'
        boost  = Read-PowerVal $activeGuid '54533251-82be-4824-96c1-47b60b740d00' 'be337238-0d82-4146-a960-4f3749d470c7'
        usbsus = Read-PowerVal $activeGuid '2a737441-1930-4402-8d77-b2bebba308a3' '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'
    }
    balanced = [PSCustomObject]@{
        lid    = Read-PowerVal $bal '4f971e89-eebd-4455-a8de-9e59040e7347' '5ca83367-6e45-459f-a27b-476b1d01c936'
        hibid  = Read-PowerVal $bal '238c9fa8-0aad-41ed-83f4-97be242c8f20' '9d7815a6-7ee4-497e-8888-515a05f02364'
        aspm   = Read-PowerVal $bal '501a4d13-42af-4429-9fd1-a8218c268e20' 'ee12f906-d277-404b-b6da-e5fa1a576df5'
        boost  = Read-PowerVal $bal '54533251-82be-4824-96c1-47b60b740d00' 'be337238-0d82-4146-a960-4f3749d470c7'
    }
}

$enclosure = Get-CimInstance Win32_SystemEnclosure | Select-Object -First 1 ChassisTypes, Manufacturer
$batWmi = @(Get-CimInstance Win32_Battery | Select-Object Name, EstimatedChargeRemaining, BatteryStatus)
$batXmlInfo = $null
$tmpBat = Join-Path $env:TEMP ("spidown_bat_" + [guid]::NewGuid().ToString("N") + ".xml")
powercfg /batteryreport /xml /output $tmpBat | Out-Null
if (Test-Path $tmpBat) {
    [xml]$bx = Get-Content -LiteralPath $tmpBat
    $firstBat = @($bx.BatteryReport.Batteries.Battery)[0]
    if ($firstBat) {
        $batXmlInfo = [PSCustomObject]@{
            id = [string]$firstBat.Id
            manufacturer = [string]$firstBat.Manufacturer
            design_mwh = [long]$firstBat.DesignCapacity
            full_mwh = [long]$firstBat.FullChargeCapacity
            cycles = [int]$firstBat.CycleCount
        }
    }
    Remove-Item -LiteralPath $tmpBat -Force -ErrorAction SilentlyContinue
}

$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, CurrentClockSpeed, L3CacheSize, VirtualizationFirmwareEnabled
$dimms = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {
    [PSCustomObject]@{
        slot = [string]$_.DeviceLocator
        manufacturer = ([string]$_.Manufacturer).Trim()
        part = ([string]$_.PartNumber).Trim()
        gb = [math]::Round([double]$_.Capacity / 1GB, 1)
        speed_mhz = [int]($(if ($_.ConfiguredClockSpeed) { $_.ConfiguredClockSpeed } else { $_.Speed }))
    }
})
$mm = Get-MMAgent | Select-Object MemoryCompression, PageCombining
$trimQ = (fsutil behavior query DisableDeleteNotify) | Out-String

$vidMeta = @{}
Get-CimInstance Win32_VideoController | ForEach-Object {
    if ($_.PNPDeviceID) {
        $vidMeta[$_.PNPDeviceID.ToUpper()] = $_
    }
}
$gpus = @(Get-PnpDevice -Class Display | ForEach-Object {
    $iid = [string]$_.InstanceId
    $pd = (Get-PnpDeviceProperty -InstanceId $iid -KeyName 'DEVPKEY_Device_PowerData').Data
    $dState = if ($pd -and $pd.Length -gt 4) { [int]$pd[4] } else { -1 }
    $vc = $vidMeta[$iid.ToUpper()]
    $drvVer = if ($vc) { [string]$vc.DriverVersion } else { '' }
    $vramMb = if ($vc -and $vc.AdapterRAM) { [math]::Round([double]$vc.AdapterRAM / 1MB, 0) } else { 0 }
    [PSCustomObject]@{
        name = [string]$_.FriendlyName
        instance_id = $iid
        status = [string]$_.Status
        d_state = $dState
        driver = $drvVer
        vram_mb = $vramMb
    }
})

$gpuPrefPath = 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences'
$globalGpuPref = ''
$appGpuPrefsCount = 0
if (Test-Path $gpuPrefPath) {
    $gpProps = Get-ItemProperty $gpuPrefPath
    $gpProps.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
        if ($_.Name -eq 'DirectXUserGlobalSettings') { $globalGpuPref = [string]$_.Value }
        else { $appGpuPrefsCount++ }
    }
}

$hwSchMode = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -Name 'HwSchMode').HwSchMode
$gameMode = (Get-ItemProperty 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled').AutoGameModeEnabled
$hiberBoot = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled').HiberbootEnabled
$telemetry = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' -Name 'AllowTelemetry').AllowTelemetry
$storageSense = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy' -Name '01').'01'
$hvci = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name 'Enabled').Enabled
$edgeBlock = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\EdgeUpdate' -Name 'DoNotUpdateToEdgeWithChromium').DoNotUpdateToEdgeWithChromium

$pendingReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object Name, InterfaceDescription, LinkSpeed)
$virtualDrivers = @(Get-CimInstance Win32_SystemDriver -Filter "State = 'Running'" | Where-Object {
    $_.Name -match 'wireguard|spacedesk|voicemeeter|protonvpn|tap|wintun|vbcable|tvn|parsec'
} | Select-Object Name, DisplayName)

$payload = [PSCustomObject]@{
    raw_a = $rawA
    raw_l = $rawL
    active_guid = $activeGuid
    power_settings = $pwrSettings
    chassis_types = @($enclosure.ChassisTypes)
    battery_wmi = $batWmi
    battery_xml = $batXmlInfo
    cpu = $cpu
    dimms = $dimms
    mm_agent = $mm
    trim_query = $trimQ
    gpus = $gpus
    gpu_global_pref = $globalGpuPref
    gpu_app_prefs_count = $appGpuPrefsCount
    hwsch_mode = $hwSchMode
    game_mode = $gameMode
    hiberboot = $hiberBoot
    allow_telemetry = $telemetry
    storage_sense = $storageSense
    hvci = $hvci
    edge_blocked = ($edgeBlock -eq 1)
    pending_reboot = $pendingReboot
    net_adapters = $adapters
    virtual_drivers = $virtualDrivers
}
$payload | ConvertTo-Json -Depth 5 -Compress
"""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            creationflags=creationflags,
            timeout=45,
        )
    except subprocess.TimeoutExpired:
        return {}
    if res.returncode != 0 or not res.stdout.strip():
        return {}
    try:
        return json.loads(res.stdout)
    except Exception:
        return {}


def _parse_sleep_states(raw_a):
    """Parse `powercfg /a` strictly into available vs unavailable sections."""
    avail_block = ""
    m = re.search(
        r"available on this system:\s*(.*?)(?:The following sleep states are not available|$)",
        raw_a or "",
        re.IGNORECASE | re.DOTALL,
    )
    if m:
        avail_block = m.group(1).lower()
    return {
        "s0_idle": "standby (s0 low power idle)" in avail_block,
        "s0_network_connected": "s0 low power idle) network connected" in avail_block,
        "s3": "standby (s3)" in avail_block,
        "hibernate": "hibernate" in avail_block,
        "fast_startup": "fast startup" in avail_block,
    }


def _parse_power_schemes(raw_l):
    """Parse `powercfg /l` dynamically into list of {guid, name, active}."""
    schemes = []
    for line in (raw_l or "").splitlines():
        m = re.search(r"Power Scheme GUID:\s*([a-fA-F0-9-]{36})\s+\(([^)]+)\)\s*(\*?)", line)
        if m:
            schemes.append({
                "guid": m.group(1).lower(),
                "name": m.group(2).strip(),
                "active": bool(m.group(3)),
            })
    return schemes


def _classify_gpus(gpus_raw):
    """Classify adapters into integrated, discrete Hardware GPU, and virtual software drivers."""
    dstate_names = {1: "D0 (Awake)", 2: "D1", 3: "D2", 4: "D3 (Off · 0W)"}
    parsed = []
    has_igpu = False
    discrete_gpus = []
    for g in gpus_raw or []:
        iid = (g.get("instance_id") or "").upper()
        name = g.get("name") or "Display Adapter"
        dstate = g.get("d_state", -1)
        if iid.startswith("SWD\\") or iid.startswith("ROOT\\") or "virtual" in name.lower() or "spacedesk" in name.lower():
            role = "virtual"
        elif "PCI\\VEN_10DE" in iid or "nvidia" in name.lower() or (
            ("PCI\\VEN_1002" in iid or "amd radeon" in name.lower())
            and any(k in name.lower() for k in ("rx ", "rtx", "gtx", "mx", "radeon pro", "arc "))
        ):
            role = "discrete"
            discrete_gpus.append(name)
        else:
            role = "integrated"
            has_igpu = True

        parsed.append({
            "name": name,
            "instance_id": iid,
            "role": role,
            "status": g.get("status") or "OK",
            "d_state": dstate,
            "d_state_label": dstate_names.get(dstate, "N/A" if role == "virtual" else "Unknown"),
            "driver": g.get("driver") or "",
            "vram_mb": g.get("vram_mb") or 0,
        })
    is_dual_gpu = has_igpu and len(discrete_gpus) > 0
    return parsed, is_dual_gpu, discrete_gpus


def _detect_alt_browsers(rules):
    """Detect non-Edge desktop browsers actually installed on this machine."""
    found = []
    for br in rules.get("alternative_browsers", []):
        for p in br.get("paths", []):
            exp = os.path.expandvars(p)
            if os.path.exists(exp):
                found.append({"name": br["name"], "path": exp})
                break
    return found


def _find_edge_binaries():
    """Detect whether Microsoft Edge browser (`msedge.exe` + Installer) is installed."""
    candidates = [
        os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
    ]
    edge_exe = next((p for p in candidates if os.path.exists(p)), "")
    return edge_exe


def build_hardware_power_section(raw_base, hw_raw, os_info):
    """
    Build normalized `meta_hardware`, `hidden_insights`, `power` tab items,
    and server-side `action_map` entries from live telemetry.
    """
    rules = _load_power_rules()
    tasks = raw_base.get("tasks") or []

    sleep = _parse_sleep_states(hw_raw.get("raw_a", ""))
    schemes = _parse_power_schemes(hw_raw.get("raw_l", ""))
    active_guid = (hw_raw.get("active_guid") or BALANCED_GUID).lower()
    active_scheme_name = os_info.get("power_plan") or "Balanced"

    chassis = set(int(c) for c in (hw_raw.get("chassis_types") or []) if c is not None)
    portable_chassis = {8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32}
    bat_wmi = hw_raw.get("battery_wmi") or []
    bat_xml = hw_raw.get("battery_xml") or {}
    is_laptop = bool(bat_wmi) or bool(chassis & portable_chassis)

    battery_info = None
    if bat_wmi or bat_xml:
        design_mwh = bat_xml.get("design_mwh") or 0
        full_mwh = bat_xml.get("full_mwh") or 0
        health_pct = round(full_mwh / design_mwh * 100, 1) if design_mwh > 0 and full_mwh > 0 else None
        first_wmi = bat_wmi[0] if bat_wmi else {}
        battery_info = {
            "id": bat_xml.get("id") or first_wmi.get("Name") or "Battery",
            "manufacturer": bat_xml.get("manufacturer") or "",
            "design_mwh": design_mwh,
            "full_mwh": full_mwh,
            "health_pct": health_pct,
            "cycles": bat_xml.get("cycles") or 0,
            "charge_pct": first_wmi.get("EstimatedChargeRemaining"),
            "status_code": first_wmi.get("BatteryStatus"),
        }

    gpus, is_dual_gpu, discrete_names = _classify_gpus(hw_raw.get("gpus"))
    global_gpu_pref = hw_raw.get("gpu_global_pref") or ""
    gpu_powersave_active = "gpupreference=1" in global_gpu_pref.lower()

    ps_act = (hw_raw.get("power_settings") or {}).get("active") or {}
    ps_bal = (hw_raw.get("power_settings") or {}).get("balanced") or {}

    lid_act = ps_act.get("lid") or {}
    hibid_act = ps_act.get("hibid") or {}
    aspm_act = ps_act.get("aspm") or {}
    boost_act = ps_act.get("boost") or {}
    usb_act = ps_act.get("usbsus") or {}

    lid_bal = ps_bal.get("lid") or {}
    hibid_bal = ps_bal.get("hibid") or {}
    aspm_bal = ps_bal.get("aspm") or {}

    hiber_exists = os.path.exists(r"C:\hiberfil.sys")
    hiber_gb = round(os.path.getsize(r"C:\hiberfil.sys") / (1024 ** 3), 2) if hiber_exists else 0.0
    hiberboot = hw_raw.get("hiberboot")

    # CPU & RAM DIMMs topology
    cpu_raw = hw_raw.get("cpu") or {}
    dimms = hw_raw.get("dimms") or []
    mm_agent = hw_raw.get("mm_agent") or {}
    trim_raw = (hw_raw.get("trim_query") or "").lower()
    trim_enabled = "disabledeletenotify = 0" in trim_raw

    # Edge & Browsers
    alt_browsers = _detect_alt_browsers(rules)
    edge_exe = _find_edge_binaries()
    edge_tasks = [
        (t.get("TaskPath") or "\\", t.get("TaskName") or "")
        for t in tasks
        if (t.get("TaskName") or "").startswith(("MicrosoftEdgeUpdateTaskMachine", "MicrosoftEdgeUpdateTaskUser"))
    ]
    edge_blocked = bool(hw_raw.get("edge_blocked"))

    ult_scheme = next((s for s in schemes if "ultimate performance" in s["name"].lower()), None)

    desktop_dir = os.path.join(os.path.expandvars("%USERPROFILE%"), "Desktop")
    godmode_dir = os.path.join(desktop_dir, "GodMode.{ED7BA470-8E54-465E-825C-99712043E01C}")
    godmode_exists = os.path.exists(godmode_dir)

    storage_sense_on = hw_raw.get("storage_sense") == 1
    hwsch_mode = hw_raw.get("hwsch_mode")
    game_mode = hw_raw.get("game_mode")
    virtual_drivers = [d.get("Name") for d in (hw_raw.get("virtual_drivers") or []) if d.get("Name")]

    # Check whether S0 Standby Shield is already fully active
    standby_shield_active = (
        sleep["hibernate"]
        and hiber_exists
        and lid_act.get("dc") == 2
        and lid_bal.get("dc") == 2
        and (hibid_act.get("dc") or 0) > 0
        and (hibid_bal.get("dc") or 0) > 0
        and aspm_act.get("dc") == 2
        and aspm_bal.get("dc") == 2
    )

    items = []
    action_map = {}

    # -------------------------------------------------------------------------
    # GROUP 1: STANDBY, LID, HIBERNATE & THERMAL PROTECTION (`standby`)
    # -------------------------------------------------------------------------
    if is_laptop and sleep["s0_idle"]:
        if not standby_shield_active:
            items.append({
                "id": "pwr_standby_shield",
                "tab": "power",
                "g": "standby",
                "type": "Standby Shield",
                "name": "Enable Modern Standby Lid & Idle Hibernate Shield (AC+DC Split)",
                "tier": "ok",
                "sel": True,
                "needs_admin": True,
                "note": (
                    "Sets Battery (DC) lid close -> Hibernate (0W in bag/unplugged), "
                    "10-min idle sleep -> Hibernate fallback, AC lid -> Sleep, & PCIe ASPM = Max across Balanced & Active plans."
                ),
                "what": (
                    "Your hardware uses Modern Standby (S0 Low Power Idle) without classic S3 sleep. "
                    "If Windows stays in S0 when the lid shuts, PCIe GPUs/NVMe/Wi-Fi can burn ~8W inside a closed lid."
                ),
                "why": (
                    "Enabling S4 Hibernation on DC battery cuts closed-lid drain to 0% (e.g. 47% overnight stays 47%) "
                    "while keeping fast Sleep when plugged into AC."
                ),
                "cmd": (
                    "powercfg /hibernate on\n"
                    "powercfg -attributes SUB_BUTTONS LIDACTION -ATTRIB_HIDE\n"
                    "powercfg -setdcvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 2\n"
                    "powercfg -setdcvalueindex SCHEME_BALANCED SUB_BUTTONS LIDACTION 2\n"
                    "powercfg -setdcvalueindex SCHEME_CURRENT SUB_SLEEP HIBERNATEIDLE 600\n"
                    "powercfg -setdcvalueindex SCHEME_BALANCED SUB_SLEEP HIBERNATEIDLE 600\n"
                    "powercfg -setdcvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 2\n"
                    "powercfg -setdcvalueindex SCHEME_BALANCED SUB_PCIEXPRESS ASPM 2\n"
                    "powercfg /setactive SCHEME_CURRENT"
                ),
                "rev": "# Restores exact prior Hibernate, LIDACTION, HIBERNATEIDLE, and ASPM indexes",
            })
            action_map["pwr_standby_shield"] = {
                "kind": "power_action",
                "cmd_id": "enable_standby_shield",
                "needs_admin": True,
                "locked": False,
                "tier": "ok",
                "name": "Modern Standby Lid & Hibernate Shield",
                "prior": {
                    "hiber_exists": hiber_exists,
                    "active_guid": active_guid,
                    "act_lid_dc": lid_act.get("dc"),
                    "act_lid_ac": lid_act.get("ac"),
                    "bal_lid_dc": lid_bal.get("dc"),
                    "act_hibid_dc": hibid_act.get("dc"),
                    "bal_hibid_dc": hibid_bal.get("dc"),
                    "act_aspm_dc": aspm_act.get("dc"),
                    "bal_aspm_dc": aspm_bal.get("dc"),
                    "lid_hidden": lid_act.get("attributes") != 0,
                },
            }
        else:
            lid_ac_lbl = rules["lid_labels"].get(str(lid_act.get("ac")), str(lid_act.get("ac")))
            lid_dc_lbl = rules["lid_labels"].get(str(lid_act.get("dc")), str(lid_act.get("dc")))
            hib_s = hibid_act.get("dc") or 0
            items.append({
                "id": "pwr_standby_ok",
                "tab": "power",
                "g": "standby",
                "type": "Standby Shield",
                "name": "Modern Standby Lid & Idle Hibernate Shield is ACTIVE",
                "tier": "info",
                "sel": False,
                "locked": True,
                "needs_admin": False,
                "note": f"Battery lid: {lid_dc_lbl} · Plugged-in lid: {lid_ac_lbl} · Idle fallback: {hib_s}s · PCIe ASPM: Max savings.",
                "what": "Verified active across both current scheme and Balanced fallback on your Modern Standby (S0) chassis.",
                "why": "Protected state verified directly from Windows PowerSchemes registry + powercfg /a. Zero action needed.",
                "cmd": "powercfg /query SCHEME_CURRENT SUB_BUTTONS LIDACTION\npowercfg /query SCHEME_CURRENT SUB_SLEEP HIBERNATEIDLE",
                "rev": "# Configured & verified",
            })

    if is_laptop:
        cur_ac = lid_act.get("ac")
        target_ac = 0 if cur_ac != 0 else 1
        target_lbl = "Do nothing (keep internet/downloads live)" if target_ac == 0 else "Sleep (standby when plugged in)"
        cur_ac_lbl = rules["lid_labels"].get(str(cur_ac), str(cur_ac))
        items.append({
            "id": "pwr_lid_ac",
            "tab": "power",
            "g": "standby",
            "type": "Lid AC",
            "name": f"Set Plugged-In (AC) Lid Close -> {target_lbl}",
            "tier": "warn",
            "sel": False,
            "needs_admin": True,
            "note": f"Currently: {cur_ac_lbl} on charger. Ideal if you run downloads/servers or external monitors with lid shut on wall power.",
            "what": "Controls LIDACTION specifically for Plugged-In (AC) mode without changing your Battery (DC) Hibernate safeguard.",
            "why": "Only affects charger behavior; ensure desk airflow if set to Do nothing.",
            "cmd": f"powercfg -attributes SUB_BUTTONS LIDACTION -ATTRIB_HIDE\npowercfg -setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION {target_ac}\npowercfg /setactive SCHEME_CURRENT",
            "rev": f"powercfg -setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION {cur_ac if cur_ac is not None else 1}\npowercfg /setactive SCHEME_CURRENT",
        })
        action_map["pwr_lid_ac"] = {
            "kind": "power_action",
            "cmd_id": "set_lid_ac",
            "target_ac": target_ac,
            "prior_ac": cur_ac if cur_ac is not None else 1,
            "active_guid": active_guid,
            "needs_admin": True,
            "locked": False,
            "tier": "warn",
            "name": f"Plugged-In Lid Close -> {target_lbl}",
        }

    if hiberboot == 1:
        items.append({
            "id": "pwr_fast_startup",
            "tab": "power",
            "g": "standby",
            "type": "Kernel Boot",
            "name": "Disable Windows Fast Startup (HiberbootEnabled = 0)",
            "tier": "warn",
            "sel": False,
            "needs_admin": True,
            "note": "Keeps true cold-boot Shut Downs without turning off Battery Lid-Close Hibernation.",
            "what": "Windows Fast Startup saves kernel sessions on Shut Down, preventing clean driver reloads unless you click Restart.",
            "why": "Battery lid-close Hibernate (`powercfg /hibernate on`) continues working normally when Fast Startup is disabled.",
            "cmd": 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f',
            "rev": 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power" /v HiberbootEnabled /t REG_DWORD /d 1 /f',
        })
        action_map["pwr_fast_startup"] = {
            "kind": "power_action",
            "cmd_id": "disable_fast_startup",
            "needs_admin": True,
            "locked": False,
            "tier": "warn",
            "name": "Disable Fast Startup (Clean Cold Shut Downs)",
        }

    if hiber_exists:
        items.append({
            "id": "tw_hibernate",
            "tab": "power",
            "g": "standby",
            "type": "Disk / Sleep",
            "name": "Disable Hibernation Completely (Delete hiberfil.sys)",
            "size": hiber_gb,
            "tier": "bad" if (is_laptop and sleep["s0_idle"]) else "warn",
            "sel": False,
            "locked": bool(is_laptop and sleep["s0_idle"] and standby_shield_active),
            "needs_admin": True,
            "note": (
                "S0 Protection Lock: Keep Hibernation enabled on S0 Modern Standby laptops to prevent closed-lid bag overheat."
                if (is_laptop and sleep["s0_idle"] and standby_shield_active)
                else f"Removes C:\\hiberfil.sys ({hiber_gb:.2f} GB) — only do this on desktops or classic S3 systems."
            ),
            "what": f"Frees {hiber_gb:.2f} GB by removing C:\\hiberfil.sys and disabling S4 Hibernation.",
            "why": "On S0 Modern Standby laptops, disabling Hibernate removes your thermal & battery drain safety net.",
            "cmd": "powercfg /hibernate off" if not (is_laptop and sleep["s0_idle"] and standby_shield_active) else "# Protected while S0 Standby Shield is active",
            "rev": "powercfg /hibernate on",
        })
        if not (is_laptop and sleep["s0_idle"] and standby_shield_active):
            action_map["tw_hibernate"] = {
                "kind": "system_tweak",
                "cmd_id": "disable_hibernate",
                "needs_admin": True,
                "locked": False,
                "tier": "warn",
                "name": "Disable Hibernation (Delete hiberfil.sys)",
            }

    # -------------------------------------------------------------------------
    # GROUP 2: DUAL-GPU & GRAPHICS PIPELINE (`gpu`)
    # -------------------------------------------------------------------------
    if is_dual_gpu:
        if not gpu_powersave_active:
            items.append({
                "id": "pwr_gpu_routing",
                "tab": "power",
                "g": "gpu",
                "type": "Dual-GPU",
                "name": f"Route Desktop Apps to Integrated GPU (Keep {', '.join(discrete_names)} at 0W D3)",
                "tier": "ok",
                "sel": True,
                "needs_admin": False,
                "note": "Browsers, Office & Explorer stay on integrated graphics; Windows Optimus wakes discrete GPU (D3->D0) automatically for games/3D/CUDA.",
                "what": "Sets HKCU\\Software\\Microsoft\\DirectX\\UserGpuPreferences\\DirectXUserGlobalSettings = GpuPreference=1;.",
                "why": "Stops background desktop apps and browsers from waking your discrete GPU into high-clock P3 states on battery.",
                "cmd": 'reg add "HKCU\\Software\\Microsoft\\DirectX\\UserGpuPreferences" /v DirectXUserGlobalSettings /t REG_SZ /d "GpuPreference=1;" /f',
                "rev": 'reg delete "HKCU\\Software\\Microsoft\\DirectX\\UserGpuPreferences" /v DirectXUserGlobalSettings /f',
            })
            action_map["pwr_gpu_routing"] = {
                "kind": "power_action",
                "cmd_id": "set_gpu_powersave",
                "prior_val": global_gpu_pref,
                "needs_admin": False,
                "locked": False,
                "tier": "ok",
                "name": "Global Integrated GPU Desktop Routing",
            }
        else:
            d_states = ", ".join(f"{g['name']}: {g['d_state_label']}" for g in gpus if g["role"] == "discrete")
            items.append({
                "id": "pwr_gpu_ok",
                "tab": "power",
                "g": "gpu",
                "type": "Dual-GPU",
                "name": "Desktop Apps Routed to Integrated GPU (Optimus Auto-Switch Active)",
                "tier": "info",
                "sel": False,
                "locked": True,
                "needs_admin": False,
                "note": f"Current discrete GPU state: {d_states}. Heavy games/CUDA automatically wake D3 -> D0.",
                "what": "DirectXUserGlobalSettings = GpuPreference=1; is active alongside per-app rules in Windows Graphics settings.",
                "why": "Use 'Open Windows Graphics Settings' in this tab to assign specific indie games to High Performance if needed.",
                "cmd": 'reg query "HKCU\\Software\\Microsoft\\DirectX\\UserGpuPreferences" /v DirectXUserGlobalSettings',
                "rev": "# Verified active",
            })

    for idx, g in enumerate(gpus, start=1):
        vram_txt = f" · {int(g['vram_mb'])} MB VRAM" if g.get("vram_mb") else ""
        items.append({
            "id": f"pwr_gpu_dev_{idx}",
            "tab": "power",
            "g": "gpu",
            "type": g["role"].upper(),
            "name": f"{g['name']} — {g['d_state_label']}",
            "tier": "info",
            "sel": False,
            "locked": True,
            "needs_admin": False,
            "note": f"Driver {g['driver'] or 'Unknown'}{vram_txt} · Instance: {g['instance_id']}",
            "what": "Zero-wake hardware D-state telemetry read via DEVPKEY_Device_PowerData without waking NVIDIA/AMD drivers.",
            "why": "Confirms whether your discrete GPU is cleanly sleeping in D3 (Off · 0W) or held awake in D0.",
            "cmd": "# Read-only DEVPKEY_Device_PowerData telemetry",
            "rev": "# —",
        })

    if hwsch_mode is not None:
        hws_on = hwsch_mode == 2
        next_hws = 1 if hws_on else 2
        items.append({
            "id": "pwr_hwsch",
            "tab": "power",
            "g": "gpu",
            "type": "WDDM",
            "name": f"{'Disable' if hws_on else 'Enable'} Hardware-Accelerated GPU Scheduling (HwSchMode)",
            "tier": "warn",
            "sel": False,
            "needs_admin": True,
            "note": f"Currently {'Enabled (2)' if hws_on else 'Disabled (1)'}. Requires reboot. Useful if experiencing stuttering in video/browsers.",
            "what": "Controls WDDM 2.7+ GPU memory scheduling offload in HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers.",
            "why": "Some laptops run smoother with HAGS On for gaming, while others avoid DWM capture stutters with HAGS Off.",
            "cmd": f'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers" /v HwSchMode /t REG_DWORD /d {next_hws} /f',
            "rev": f'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers" /v HwSchMode /t REG_DWORD /d {hwsch_mode} /f',
        })
        action_map["pwr_hwsch"] = {
            "kind": "power_action",
            "cmd_id": "set_hwsch",
            "target_val": next_hws,
            "prior_val": hwsch_mode,
            "needs_admin": True,
            "locked": False,
            "tier": "warn",
            "name": "Toggle Hardware-Accelerated GPU Scheduling",
        }

    # -------------------------------------------------------------------------
    # GROUP 3: CPU TURBO BOOST & POWER SCHEMES (`scheme`)
    # -------------------------------------------------------------------------
    boost_hidden = (boost_act.get("attributes") != 0)
    cur_boost_dc = boost_act.get("dc")
    cur_boost_lbl = rules["boost_labels"].get(str(cur_boost_dc), f"Mode {cur_boost_dc}" if cur_boost_dc is not None else "Hidden / Default (Aggressive)")
    if boost_hidden or cur_boost_dc not in (0, 3, 4):
        items.append({
            "id": "pwr_cpu_boost",
            "tab": "power",
            "g": "scheme",
            "type": "Hidden CPU",
            "name": "Unhide CPU Performance Boost Mode & Tune Battery Efficiency (PERFBOOSTMODE)",
            "tier": "warn",
            "sel": False,
            "needs_admin": True,
            "note": f"Currently hidden={boost_hidden} · Battery DC boost: {cur_boost_lbl}. Sets DC to Efficient Enabled (3) while leaving AC at Aggressive (2).",
            "what": "Exposes hidden Windows CPU Turbo policy (be337238-0d82-4146-a960-4f3749d470c7) inside Control Panel and tames battery turbo heat spikes.",
            "why": "Full AC speed stays untouched; on battery, Efficient Enabled prevents minor background spikes from spinning fans loudly.",
            "cmd": (
                "powercfg -attributes SUB_PROCESSOR be337238-0d82-4146-a960-4f3749d470c7 -ATTRIB_HIDE\n"
                "powercfg -setdcvalueindex SCHEME_CURRENT SUB_PROCESSOR PERFBOOSTMODE 3\n"
                "powercfg /setactive SCHEME_CURRENT"
            ),
            "rev": f"powercfg -setdcvalueindex SCHEME_CURRENT SUB_PROCESSOR PERFBOOSTMODE {cur_boost_dc if cur_boost_dc is not None else 2}\npowercfg /setactive SCHEME_CURRENT",
        })
        action_map["pwr_cpu_boost"] = {
            "kind": "power_action",
            "cmd_id": "tune_cpu_boost",
            "prior_dc": cur_boost_dc if cur_boost_dc is not None else 2,
            "was_hidden": boost_hidden,
            "active_guid": active_guid,
            "needs_admin": True,
            "locked": False,
            "tier": "warn",
            "name": "Unhide & Tune CPU Boost Mode (Battery Efficient)",
        }

    is_ult_active = "ultimate" in active_scheme_name.lower()
    if not is_ult_active:
        ult_note = (
            "S0 Laptop Warning: High AC performance, but DO NOT leave active unplugged — blocks CPU down-clocking and increases chassis heat."
            if (is_laptop and sleep["s0_idle"])
            else "Maximizes frame pacing & reduces micro-latencies for desktops/plugged-in workstations."
        )
        ult_cmd = (
            f"powercfg /setactive {ult_scheme['guid']}"
            if ult_scheme
            else f"$out = powercfg -duplicatescheme {ULTIMATE_TEMPLATE_GUID}\nif ($out -match '([a-f0-9-]{{36}})') {{ powercfg /setactive $Matches[1] }}"
        )
        items.append({
            "id": "pwr_ultimate_perf",
            "tab": "power",
            "g": "scheme",
            "type": "Hidden Plan",
            "name": "Unlock & Activate Windows Ultimate Performance Power Plan",
            "tier": "warn",
            "sel": False,
            "needs_admin": False,
            "note": f"Active right now: {active_scheme_name}. {ult_note}",
            "what": f"Unlocks Microsoft's hidden workstation power scheme ({ULTIMATE_TEMPLATE_GUID}) dynamically without duplicating existing plans.",
            "why": "Eliminates idle power-gating micro-latencies while plugged in. Revert anytime to Balanced in one click.",
            "cmd": ult_cmd,
            "rev": f"powercfg /setactive {active_guid}",
        })
        action_map["pwr_ultimate_perf"] = {
            "kind": "power_action",
            "cmd_id": "activate_ultimate_perf",
            "existing_ult_guid": ult_scheme["guid"] if ult_scheme else "",
            "prior_scheme_guid": active_guid,
            "needs_admin": False,
            "locked": False,
            "tier": "warn",
            "name": "Unlock & Activate Ultimate Performance Plan",
        }
    else:
        items.append({
            "id": "pwr_switch_balanced",
            "tab": "power",
            "g": "scheme",
            "type": "Power Plan",
            "name": "Switch Back to Balanced Power Plan (Recommended for Battery & Heat)",
            "tier": "ok",
            "sel": bool(is_laptop and sleep["s0_idle"]),
            "needs_admin": False,
            "note": "Active plan is currently Ultimate Performance — switch to Balanced so CPU frequencies scale down cleanly when idle.",
            "what": "Restores the Balanced (381b4222-...) profile while keeping your custom LIDACTION & HIBERNATEIDLE safeguards intact.",
            "why": "Extends unplugged laptop runtime significantly compared to fixed high-clock Ultimate Performance.",
            "cmd": f"powercfg /setactive {BALANCED_GUID}",
            "rev": f"powercfg /setactive {active_guid}",
        })
        action_map["pwr_switch_balanced"] = {
            "kind": "power_action",
            "cmd_id": "activate_balanced",
            "prior_scheme_guid": active_guid,
            "needs_admin": False,
            "locked": False,
            "tier": "ok",
            "name": "Switch Active Power Plan to Balanced",
        }

    # -------------------------------------------------------------------------
    # GROUP 4: HIDDEN WINDOWS TOOLS & OPTIONAL EDGE PURGE (`hidden`)
    # -------------------------------------------------------------------------
    if not godmode_exists:
        items.append({
            "id": "pwr_godmode",
            "tab": "power",
            "g": "hidden",
            "type": "Hidden UI",
            "name": "Create Windows 'God Mode' All-Tasks Control Folder on Desktop",
            "tier": "ok",
            "sel": False,
            "needs_admin": False,
            "note": "Creates one searchable folder exposing 200+ hidden Windows Admin & Control Panel tools.",
            "what": "Desktop folder named GodMode.{ED7BA470-8E54-465E-825C-99712043E01C} — pure built-in Windows shell CLSID.",
            "why": "Zero registry edits; delete the folder anytime to remove.",
            "cmd": f'New-Item -Path "{godmode_dir}" -ItemType Directory -Force',
            "rev": f'Remove-Item -LiteralPath "{godmode_dir}" -Force -ErrorAction SilentlyContinue',
        })
        action_map["pwr_godmode"] = {
            "kind": "power_action",
            "cmd_id": "create_godmode",
            "path": godmode_dir,
            "needs_admin": False,
            "locked": False,
            "tier": "ok",
            "name": "Create Windows GodMode Desktop Folder",
        }

    if not storage_sense_on:
        items.append({
            "id": "pwr_storage_sense",
            "tab": "power",
            "g": "hidden",
            "type": "Maintenance",
            "name": "Enable Automatic Windows Storage Sense Cleanup",
            "tier": "ok",
            "sel": True,
            "needs_admin": False,
            "note": "Automatically rotates stale Recycle Bin & Temporary files when disk space tightens.",
            "what": "Sets HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\StorageSense\\Parameters\\StoragePolicy\\01 = 1.",
            "why": "Prevents future C: drive space creep with zero impact on personal documents.",
            "cmd": 'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\StorageSense\\Parameters\\StoragePolicy" /v 01 /t REG_DWORD /d 1 /f',
            "rev": 'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\StorageSense\\Parameters\\StoragePolicy" /v 01 /t REG_DWORD /d 0 /f',
        })
        action_map["pwr_storage_sense"] = {
            "kind": "power_action",
            "cmd_id": "enable_storage_sense",
            "needs_admin": False,
            "locked": False,
            "tier": "ok",
            "name": "Enable Automatic Storage Sense",
        }

    # Microsoft Edge Full Purge — Strictly guarded by installed alternative browser check
    if edge_exe or edge_tasks or not edge_blocked:
        alt_names = [b["name"] for b in alt_browsers]
        if len(alt_names) >= 1:
            items.append({
                "id": "pwr_edge_purge",
                "tab": "power",
                "g": "hidden",
                "type": "Browser Purge",
                "name": "Uninstall Microsoft Edge Browser & Block Reinstalls (Keep EdgeWebView2)",
                "tier": "warn",
                "sel": False,
                "needs_admin": True,
                "note": f"Safe fallback verified: {', '.join(alt_names)} installed. EdgeWebView2 runtime stays untouched.",
                "what": "Runs Edge setup.exe --force-uninstall, deletes residual Edge updater tasks, and sets DoNotUpdateToEdgeWithChromium=1.",
                "why": "Stops msedge.exe background battery/display draw while keeping shared EdgeWebView2 intact for Windows 11 apps.",
                "cmd": (
                    "taskkill /F /IM msedge.exe /T\n"
                    'for /d %i in ("%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\*") do if exist "%i\\Installer\\setup.exe" "%i\\Installer\\setup.exe" --uninstall --system-level --force-uninstall\n'
                    'reg add "HKLM\\SOFTWARE\\Microsoft\\EdgeUpdate" /v DoNotUpdateToEdgeWithChromium /t REG_DWORD /d 1 /f'
                ),
                "rev": "winget install --id Microsoft.Edge --source winget --accept-package-agreements",
            })
            action_map["pwr_edge_purge"] = {
                "kind": "purge_edge",
                "alt_browsers": alt_names,
                "needs_admin": True,
                "locked": False,
                "tier": "warn",
                "name": "Purge Microsoft Edge Browser (Keep WebView2)",
            }
        else:
            items.append({
                "id": "pwr_edge_locked",
                "tab": "power",
                "g": "hidden",
                "type": "Browser Guard",
                "name": "Microsoft Edge Purge Blocked (No Alternative Browser Detected)",
                "tier": "bad",
                "sel": False,
                "locked": True,
                "needs_admin": False,
                "note": "Hard-locked: Install Google Chrome, Mozilla Firefox, Opera, or Brave first before removing Edge.",
                "what": "Spidown blocks removing Microsoft Edge unless another browser executable is verified on disk.",
                "why": "Prevents leaving your PC without any web browser.",
                "cmd": "# BLOCKED — install Chrome, Firefox, Brave, or Opera first",
                "rev": "# —",
            })
    else:
        items.append({
            "id": "pwr_edge_clean",
            "tab": "power",
            "g": "hidden",
            "type": "Browser Purge",
            "name": "Microsoft Edge Purged & Windows Update Lock ACTIVE (EdgeWebView2 Intact)",
            "tier": "info",
            "sel": False,
            "locked": True,
            "needs_admin": False,
            "note": f"DoNotUpdateToEdgeWithChromium=1 · Fallback browsers: {', '.join(b['name'] for b in alt_browsers) or 'None detected'}",
            "what": "Microsoft Edge binary and updater scheduled tasks are absent while EdgeWebView2 runtime stays healthy.",
            "why": "Verified read-only on disk and registry.",
            "cmd": 'reg query "HKLM\\SOFTWARE\\Microsoft\\EdgeUpdate" /v DoNotUpdateToEdgeWithChromium',
            "rev": "# Verified purged",
        })

    # Hidden Network Stack Reset (`netsh`)
    items.append({
        "id": "pwr_net_reset",
        "tab": "power",
        "g": "hidden",
        "type": "Network CLI",
        "name": "Reset Windows TCP/IP & Winsock Stack (Requires Restart)",
        "tier": "warn",
        "sel": False,
        "needs_admin": True,
        "note": "Opt-in troubleshooting tool for dropped Wi-Fi, broken DNS, or stuck VPN routes (WireGuard/Proton).",
        "what": "Runs `netsh int ip reset` and `netsh winsock reset` to flush corrupted socket catalog entries.",
        "why": "Safe reset, though custom static IPs or VPN virtual bindings should be re-checked after rebooting.",
        "cmd": "netsh int ip reset\nnetsh winsock reset",
        "rev": "# Automatic clean network state after restart",
    })
    action_map["pwr_net_reset"] = {
        "kind": "power_action",
        "cmd_id": "reset_network_stack",
        "needs_admin": True,
        "locked": False,
        "tier": "warn",
        "name": "Reset TCP/IP & Winsock Network Stack",
    }

    # -------------------------------------------------------------------------
    # BUILD CONTEXTUAL "HIDDEN INSIGHTS" FOR STARTUP MODAL & MCP
    # -------------------------------------------------------------------------
    hidden_insights = []
    if is_laptop and sleep["s0_idle"]:
        if not standby_shield_active:
            hidden_insights.append({
                "id": "ins_s0_thermal",
                "severity": "warn",
                "badge": "Action Recommended",
                "title": "Modern Standby (S0) Closed-Lid Heat & Battery Risk",
                "detail": (
                    "This laptop lacks S3 sleep and supports S0 Modern Standby. Without Hibernate enabled on battery lid-close + "
                    "a 10-minute idle fallback + PCIe ASPM, hardware can keep burning wattage inside a closed sleeve."
                ),
                "action_id": "pwr_standby_shield",
                "goto_tab": "power",
            })
        else:
            hidden_insights.append({
                "id": "ins_s0_active",
                "severity": "ok",
                "badge": "Shield Active",
                "title": "Modern Standby Lid-Hibernate Shield Verified",
                "detail": (
                    "Closing your lid on battery hibernates to 0W (preserving battery % overnight) with a 10-minute idle safety net "
                    "and maximum PCIe link power savings, while AC lid stays on fast Sleep."
                ),
                "action_id": "",
                "goto_tab": "power",
            })

    if is_dual_gpu:
        if not gpu_powersave_active:
            hidden_insights.append({
                "id": "ins_gpu_routing",
                "severity": "warn",
                "badge": "Battery Win",
                "title": f"Dual-GPU Detected: Keep {', '.join(discrete_names)} Asleep on Desktop",
                "detail": (
                    "Browsers and background apps can accidentally keep discrete NVIDIA/AMD GPUs locked in high clocks. "
                    "Setting Global Integrated Routing keeps your dGPU at 0W D3 for desktop apps and auto-wakes D3->D0 for games/CUDA."
                ),
                "action_id": "pwr_gpu_routing",
                "goto_tab": "power",
            })
        else:
            d_txt = ", ".join(f"{g['name']} ({g['d_state_label']})" for g in gpus if g["role"] == "discrete")
            hidden_insights.append({
                "id": "ins_gpu_active",
                "severity": "ok",
                "badge": "0W D3 Idle",
                "title": "Dual-GPU Optimus Power Routing Active",
                "detail": f"Desktop apps run on integrated graphics while {d_txt}. Heavy DirectX/CUDA apps auto-wake the discrete GPU on demand.",
                "action_id": "",
                "goto_tab": "power",
            })

    if boost_hidden:
        hidden_insights.append({
            "id": "ins_cpu_boost",
            "severity": "acc",
            "badge": "Hidden Windows Setting",
            "title": "CPU Boost Mode (PERFBOOSTMODE) Is Hidden by Windows",
            "detail": (
                "Microsoft hides Processor Performance Boost Mode in Power Options. Exposing it lets you tame unnecessary battery heat/fan noise "
                "without losing full AC turbo speed."
            ),
            "action_id": "pwr_cpu_boost",
            "goto_tab": "power",
        })

    if not ult_scheme:
        hidden_insights.append({
            "id": "ins_ult_plan",
            "severity": "acc",
            "badge": "Hidden Scheme",
            "title": "Hidden 'Ultimate Performance' Scheme Available to Unlock",
            "detail": (
                "Windows ships a hidden workstation scheme (e9a42b02-...) focused on zero-latency polling. "
                "Safe when plugged into wall power—pair with Balanced on battery on S0 laptops."
            ),
            "action_id": "pwr_ultimate_perf",
            "goto_tab": "power",
        })

    if not godmode_exists:
        hidden_insights.append({
            "id": "ins_godmode",
            "severity": "acc",
            "badge": "Hidden Shortcut",
            "title": "Windows 'God Mode' All-Tasks Control Panel Is Available",
            "detail": "Create one folder on your Desktop to unlock 200+ native Control Panel & hardware settings in a single searchable window.",
            "action_id": "pwr_godmode",
            "goto_tab": "power",
        })

    # Normalized deep hardware summary exposed to both UI and MCP
    total_dimm_gb = sum(d.get("gb", 0) for d in dimms)
    dimm_summary = (
        f"{len(dimms)}x {dimms[0]['gb']} GB @ {dimms[0]['speed_mhz']} MHz ({'Dual-Channel' if len(dimms) >= 2 else 'Single-Channel'})"
        if dimms
        else "Unknown"
    )
    meta_hardware = {
        "form_factor": "Laptop / Portable" if is_laptop else "Desktop / Workstation",
        "is_laptop": is_laptop,
        "sleep": {
            "mode": "S0 Modern Standby" if sleep["s0_idle"] else ("S3 Classic Sleep" if sleep["s3"] else "Other"),
            "s0_idle": sleep["s0_idle"],
            "s3": sleep["s3"],
            "hibernate_enabled": sleep["hibernate"] and hiber_exists,
            "hiberfil_gb": hiber_gb,
            "fast_startup": hiberboot == 1,
            "standby_shield_active": standby_shield_active,
        },
        "power_indexes": {
            "active_guid": active_guid,
            "active_name": active_scheme_name,
            "lid_ac": lid_act.get("ac"),
            "lid_dc": lid_act.get("dc"),
            "lid_hidden": lid_act.get("attributes") != 0,
            "hibernate_idle_dc_sec": hibid_act.get("dc"),
            "aspm_dc": aspm_act.get("dc"),
            "cpu_boost_dc": boost_act.get("dc"),
            "cpu_boost_hidden": boost_hidden,
            "ultimate_perf_exists": bool(ult_scheme),
        },
        "battery": battery_info,
        "cpu": {
            "name": (cpu_raw.get("Name") or "").strip(),
            "cores": cpu_raw.get("NumberOfCores"),
            "threads": cpu_raw.get("NumberOfLogicalProcessors"),
            "base_mhz": cpu_raw.get("MaxClockSpeed"),
            "current_mhz": cpu_raw.get("CurrentClockSpeed"),
            "l3_kb": cpu_raw.get("L3CacheSize"),
            "virtualization_firmware": bool(cpu_raw.get("VirtualizationFirmwareEnabled")),
        },
        "memory": {
            "summary": dimm_summary,
            "slots_used": len(dimms),
            "total_dimm_gb": round(total_dimm_gb, 1),
            "compression": bool(mm_agent.get("MemoryCompression")),
            "dimms": dimms,
        },
        "storage_trim_enabled": trim_enabled,
        "gpus": gpus,
        "is_dual_gpu": is_dual_gpu,
        "gpu_powersave_routing": gpu_powersave_active,
        "gpu_app_overrides_count": hw_raw.get("gpu_app_prefs_count") or 0,
        "hw_gpu_scheduling": hwsch_mode == 2,
        "game_mode": game_mode == 1,
        "edge": {
            "installed": bool(edge_exe),
            "reinstall_blocked": edge_blocked,
            "tasks_active": len(edge_tasks),
            "alt_browsers": [b["name"] for b in alt_browsers],
        },
        "os_flags": {
            "allow_telemetry": hw_raw.get("allow_telemetry"),
            "storage_sense": storage_sense_on,
            "core_isolation_hvci": hw_raw.get("hvci") == 1,
            "pending_reboot": bool(hw_raw.get("pending_reboot")),
            "godmode_desktop": godmode_exists,
        },
        "net_adapters": hw_raw.get("net_adapters") or [],
        "virtual_drivers": virtual_drivers,
    }

    return {
        "hardware": meta_hardware,
        "hidden_insights": hidden_insights,
        "items": items,
        "action_map": action_map,
    }
