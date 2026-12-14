"""Local configuration baseline.

These checks read this computer. They record encryption, boot policy, account
policy, SMB signing, Remote Desktop, update age, DNS, proxy, and the connected
Wi-Fi network. They do not change settings and they do not probe other hosts.
"""

import json
import platform
import re
import tempfile
import os
from datetime import date, datetime
from typing import Optional

from netutil import run_command

_UPDATE_STALE_DAYS = 60

_WINDOWS_SCRIPT = r"""
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'
$out = [ordered]@{}
try { $out.secure_boot = [bool](Confirm-SecureBootUEFI) } catch { $out.secure_boot_error = $_.Exception.Message }
try {
  $out.bitlocker = @(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
      mount = $_.MountPoint
      protection = [string]$_.ProtectionStatus
      status = [string]$_.VolumeStatus
    }
  })
} catch { $out.bitlocker_error = $_.Exception.Message }
$out.accounts = ((net accounts) | Out-String)
$out.admins = ((net localgroup Administrators) | Out-String)
try {
  $smb = Get-SmbServerConfiguration -ErrorAction Stop
  $out.smb = [pscustomobject]@{
    EnableSecuritySignature = [bool]$smb.EnableSecuritySignature
    RequireSecuritySignature = [bool]$smb.RequireSecuritySignature
  }
} catch { $out.smb_error = $_.Exception.Message }
try {
  $deny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
  $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
  $out.rdp = [pscustomobject]@{ enabled = ($deny -eq 0); nla = ($nla -eq 1) }
} catch { $out.rdp_error = $_.Exception.Message }
try {
  $last = Get-CimInstance Win32_QuickFixEngineering | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn | Select-Object -Last 1
  if ($last) {
    $out.hotfix = [pscustomobject]@{
      id = [string]$last.HotFixID
      installed = $last.InstalledOn.ToString('yyyy-MM-dd')
    }
  }
} catch { $out.hotfix_error = $_.Exception.Message }
try {
  $out.dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop |
    Where-Object { $_.ServerAddresses } |
    ForEach-Object {
      [pscustomobject]@{ interface = $_.InterfaceAlias; servers = @($_.ServerAddresses) }
    })
} catch { $out.dns_error = $_.Exception.Message }
$out.proxy = ((netsh winhttp show proxy) | Out-String)
$out.wifi = ((netsh wlan show interfaces) | Out-String)
$out | ConvertTo-Json -Depth 6 -Compress
"""


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def _on_off(value) -> str:
    if value is True or value == 1:
        return "on"
    if value is False or value == 0:
        return "off"
    text = str(value or "").strip().lower()
    if text in {"on", "1", "enabled", "true"}:
        return "on"
    if text in {"off", "0", "disabled", "false"}:
        return "off"
    return "unknown"


def _load_outer_json(text: str) -> dict:
    start = (text or "").find("{")
    end = (text or "").rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object")
    data = json.loads(text[start : end + 1])
    if not isinstance(data, dict):
        raise ValueError("baseline JSON was not an object")
    return data


def _powershell_json(script: str, timeout: float = 45) -> dict:
    path = None
    try:
        handle = tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False, encoding="utf-8")
        path = handle.name
        handle.write(script)
        handle.close()
        text = run_command(
            ["powershell", "-NoProfile", "-NonInteractive", "-File", path],
            timeout=timeout,
        )
    finally:
        if path:
            try:
                os.remove(path)
            except OSError:
                pass
    return _load_outer_json(text)


def parse_net_accounts(text: str) -> dict:
    """Parse ``net accounts`` password and lockout lines."""
    patterns = {
        "minimum_length": r"Minimum password length:\s+(\S+)",
        "lockout_threshold": r"Lockout threshold:\s+(\S+)",
        "maximum_age_days": r"Maximum password age \(days\):\s+(\S+)",
    }
    parsed = {}
    for key, pattern in patterns.items():
        match = re.search(pattern, text or "", re.I)
        if not match:
            continue
        token = match.group(1)
        if key == "minimum_length" and token.isdigit():
            parsed[key] = int(token)
        else:
            parsed[key] = token
    return parsed


def parse_localgroup_members(text: str) -> list:
    """Parse member names from ``net localgroup Administrators``."""
    members = []
    started = False
    for line in (text or "").splitlines():
        if line.strip().startswith("---"):
            started = True
            continue
        if not started:
            continue
        if line.lower().startswith("the command completed"):
            break
        name = line.strip()
        if name:
            members.append(name)
    return members


def parse_wlan_interfaces(text: str) -> dict:
    """Parse the first ``netsh wlan show interfaces`` block."""
    fields = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields[key.strip().lower()] = value.strip()
    return {
        "state": fields.get("state", ""),
        "ssid": fields.get("ssid", ""),
        "auth": fields.get("authentication", ""),
    }


def parse_winhttp_proxy(text: str) -> dict:
    server = ""
    for line in (text or "").splitlines():
        if "proxy server" in line.lower() and ":" in line:
            server = line.split(":", 1)[1].strip()
    enabled = bool(server) and server.lower() not in {"(none)", "none", "direct"}
    if "direct access" in (text or "").lower() and not enabled:
        return {"enabled": False, "server": ""}
    return {"enabled": enabled, "server": server}


def parse_filevault(text: str) -> str:
    lower = (text or "").lower()
    if "filevault is on" in lower:
        return "on"
    if "filevault is off" in lower:
        return "off"
    return "unknown"


def parse_mokutil(text: str) -> str:
    lower = (text or "").lower()
    if "secureboot enabled" in lower:
        return "on"
    if "secureboot disabled" in lower:
        return "off"
    return "unknown"


def update_is_stale(installed: str, today: Optional[date] = None, days: int = _UPDATE_STALE_DAYS) -> bool:
    try:
        stamp = datetime.strptime(installed, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return False
    current = today or date.today()
    return (current - stamp).days > days


def normalize_windows_baseline(raw: dict) -> dict:
    """Turn one PowerShell JSON object into the baseline record."""
    raw = raw or {}
    secure = raw.get("secure_boot")
    if secure is True:
        secure_boot = "on"
    elif secure is False:
        secure_boot = "off"
    else:
        secure_boot = "unknown"
    volumes = []
    for item in _as_list(raw.get("bitlocker")):
        if not isinstance(item, dict):
            continue
        volumes.append(
            {
                "mount": item.get("mount") or item.get("MountPoint") or "",
                "protection": _on_off(item.get("protection") if "protection" in item else item.get("ProtectionStatus")),
            }
        )
    smb = raw.get("smb") if isinstance(raw.get("smb"), dict) else {}
    required = smb.get("RequireSecuritySignature")
    signing = None if required is None else bool(required)
    rdp = raw.get("rdp") if isinstance(raw.get("rdp"), dict) else {}
    hotfix = raw.get("hotfix") if isinstance(raw.get("hotfix"), dict) else {}
    dns = []
    for item in _as_list(raw.get("dns")):
        if not isinstance(item, dict):
            continue
        servers = item.get("servers") or item.get("ServerAddresses") or []
        if isinstance(servers, str):
            servers = [servers]
        if servers:
            dns.append(
                {
                    "interface": item.get("interface") or item.get("InterfaceAlias") or "",
                    "servers": [str(server) for server in servers],
                }
            )
    record = {
        "secure_boot": secure_boot,
        "encryption": volumes,
        "admins": parse_localgroup_members(str(raw.get("admins") or "")),
        "password": parse_net_accounts(str(raw.get("accounts") or "")),
        "smb_signing_required": signing,
        "rdp": {
            "enabled": bool(rdp.get("enabled")) if "enabled" in rdp else None,
            "nla": bool(rdp.get("nla")) if "nla" in rdp else None,
        },
        "last_update": str(hotfix.get("installed") or ""),
        "last_update_id": str(hotfix.get("id") or ""),
        "dns": dns,
        "proxy": parse_winhttp_proxy(str(raw.get("proxy") or "")),
        "wifi": parse_wlan_interfaces(str(raw.get("wifi") or "")),
        "errors": [str(raw[key]) for key in raw if key.endswith("_error") and raw.get(key)],
    }
    record["lines"] = _summary_lines(record)
    return record


def _summary_lines(record: dict) -> list:
    lines = [f"Secure Boot: {record.get('secure_boot', 'unknown')}"]
    volumes = record.get("encryption") or []
    if volumes:
        rendered = ", ".join(
            f"{item.get('mount') or '?'} {item.get('protection') or 'unknown'}" for item in volumes
        )
        lines.append(f"Encryption: {rendered}")
    else:
        lines.append("Encryption: unknown")
    password = record.get("password") or {}
    if "minimum_length" in password:
        lines.append(f"Minimum password length: {password['minimum_length']}")
    if password.get("lockout_threshold"):
        lines.append(f"Lockout threshold: {password['lockout_threshold']}")
    admins = record.get("admins") or []
    if admins:
        lines.append("Local administrators: " + ", ".join(admins))
    signing = record.get("smb_signing_required")
    if signing is True:
        lines.append("SMB signing required: yes")
    elif signing is False:
        lines.append("SMB signing required: no")
    rdp = record.get("rdp") or {}
    if rdp.get("enabled") is True:
        lines.append("Remote Desktop: enabled" + (" with NLA" if rdp.get("nla") else " without NLA"))
    elif rdp.get("enabled") is False:
        lines.append("Remote Desktop: disabled")
    if record.get("last_update"):
        label = record["last_update"]
        if record.get("last_update_id"):
            label += f" ({record['last_update_id']})"
        lines.append(f"Last update: {label}")
    wifi = record.get("wifi") or {}
    if wifi.get("state"):
        if wifi.get("ssid"):
            lines.append(f"Connected Wi-Fi: {wifi['ssid']} ({wifi.get('auth') or 'unknown auth'})")
        else:
            lines.append(f"Wi-Fi interface: {wifi['state']}")
    proxy = record.get("proxy") or {}
    if proxy.get("enabled"):
        lines.append(f"WinHTTP proxy: {proxy.get('server')}")
    dns = record.get("dns") or []
    if dns:
        servers = []
        for item in dns:
            for server in item.get("servers") or []:
                if server not in servers:
                    servers.append(server)
        if servers:
            lines.append("DNS servers: " + ", ".join(servers[:6]))
    return lines


def collect_windows_baseline() -> dict:
    raw = _powershell_json(_WINDOWS_SCRIPT)
    record = normalize_windows_baseline(raw)
    record["evidence"] = json.dumps(raw, indent=2)
    record["source"] = "powershell"
    return record


def collect_linux_baseline() -> dict:
    secure = parse_mokutil(run_command(["mokutil", "--sb-state"], timeout=8))
    mounts = run_command(["findmnt", "-n", "-o", "FSTYPE,TARGET"], timeout=8)
    encrypted = []
    for line in mounts.splitlines():
        parts = line.split(None, 1)
        if parts and "crypt" in parts[0].lower():
            encrypted.append({"mount": parts[1] if len(parts) > 1 else "", "protection": "on"})
    record = {
        "secure_boot": secure,
        "encryption": encrypted,
        "admins": [],
        "password": {},
        "smb_signing_required": None,
        "rdp": {},
        "last_update": "",
        "last_update_id": "",
        "dns": [],
        "proxy": {"enabled": False, "server": ""},
        "wifi": {},
        "errors": [],
        "source": "linux",
        "evidence": mounts,
    }
    record["lines"] = _summary_lines(record)
    return record


def collect_macos_baseline() -> dict:
    encryption = parse_filevault(run_command(["fdesetup", "status"], timeout=8))
    volumes = [{"mount": "/", "protection": encryption}] if encryption in {"on", "off"} else []
    record = {
        "secure_boot": "unknown",
        "encryption": volumes,
        "admins": [],
        "password": {},
        "smb_signing_required": None,
        "rdp": {},
        "last_update": "",
        "last_update_id": "",
        "dns": [],
        "proxy": {"enabled": False, "server": ""},
        "wifi": {},
        "errors": [],
        "source": "macos",
        "evidence": "",
    }
    record["lines"] = _summary_lines(record)
    return record


def collect_baseline() -> dict:
    """Collect the baseline for this operating system. Failures stay inside the record."""
    try:
        system = platform.system()
        if system == "Windows":
            return collect_windows_baseline()
        if system == "Linux":
            return collect_linux_baseline()
        if system == "Darwin":
            return collect_macos_baseline()
    except Exception as exc:
        return {"errors": [str(exc)], "lines": [f"Baseline checks could not run: {exc}"]}
    return {"errors": ["This operating system has no baseline checks."], "lines": []}
