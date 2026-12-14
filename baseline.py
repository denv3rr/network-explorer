"""Local configuration baseline.

These checks read this computer. They record encryption, boot policy, account
policy, sign-in flags, SMB signing, Remote Desktop, update age, DNS, proxy,
and the connected Wi-Fi network. They do not change settings and they do not
probe other hosts.

Sign-in checks read flags and account names only. Saved passwords, password
hashes, and the Winlogon DefaultPassword value are never read.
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
  $smbOut = [ordered]@{
    EnableSecuritySignature = [bool]$smb.EnableSecuritySignature
    RequireSecuritySignature = [bool]$smb.RequireSecuritySignature
  }
  if ($null -ne $smb.EnableSMB1Protocol) { $smbOut.EnableSMB1Protocol = [bool]$smb.EnableSMB1Protocol }
  $out.smb = [pscustomobject]$smbOut
} catch { $out.smb_error = $_.Exception.Message }
try {
  $winlogon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop
  $flag = $winlogon.AutoAdminLogon
  $out.autologon = [pscustomobject]@{
    enabled = ($null -ne $flag -and [string]$flag -eq '1')
    user = [string]$winlogon.DefaultUserName
  }
} catch { $out.autologon_error = $_.Exception.Message }
try {
  $policy = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
  $uac = [ordered]@{}
  if ($null -ne $policy.EnableLUA) { $uac.enable_lua = [int]$policy.EnableLUA }
  if ($null -ne $policy.ConsentPromptBehaviorAdmin) { $uac.consent = [int]$policy.ConsentPromptBehaviorAdmin }
  $out.uac = [pscustomobject]$uac
} catch { $out.uac_error = $_.Exception.Message }
try {
  $out.local_users = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
      name = [string]$_.Name
      enabled = [bool]$_.Enabled
      password_never_expires = [bool]$_.PasswordNeverExpires
      password_required = [bool]$_.PasswordRequired
      guest = ([string]$_.SID -match '-501$')
    }
  })
} catch { $out.local_users_error = $_.Exception.Message }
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


def parse_autologon(raw) -> dict:
    """Keep the automatic sign-in flag and account name. Drop every other key."""
    raw = raw if isinstance(raw, dict) else {}
    if raw.get("enabled") is True:
        enabled = True
    elif raw.get("enabled") is False:
        enabled = False
    else:
        enabled = None
    return {"enabled": enabled, "user": str(raw.get("user") or "").strip()}


def parse_uac(raw) -> dict:
    """Read whether User Account Control is on and whether it asks first."""
    raw = raw if isinstance(raw, dict) else {}
    record = {}
    if raw.get("enable_lua") is not None:
        try:
            record["enabled"] = "off" if int(raw["enable_lua"]) == 0 else "on"
        except (TypeError, ValueError):
            pass
    if raw.get("consent") is not None:
        try:
            consent = int(raw["consent"])
        except (TypeError, ValueError):
            consent = None
        if consent == 0:
            record["prompt"] = "silent"
        elif consent is not None:
            record["prompt"] = "ask"
    return record


def parse_local_accounts(raw) -> list:
    """Keep account flags. A password value on the input is not copied."""
    accounts = []
    for item in _as_list(raw):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        account = {"name": name, "enabled": bool(item.get("enabled"))}
        if item.get("password_required") is not None:
            account["password_required"] = bool(item.get("password_required"))
        if item.get("password_never_expires") is not None:
            account["password_never_expires"] = bool(item.get("password_never_expires"))
        if item.get("guest") is True or name.lower() == "guest":
            account["guest"] = True
        accounts.append(account)
    return accounts


def parse_sshd_config(text: str) -> dict:
    """Read global sshd settings. The first value wins. Match blocks are skipped."""
    permit_root = None
    empty = None
    for line in (text or "").splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        key = parts[0].lower()
        if key == "match":
            break
        if len(parts) < 2:
            continue
        value = parts[1].strip().split()[0].strip("\"'").lower()
        if key == "permitrootlogin" and permit_root is None:
            permit_root = value
        elif key == "permitemptypasswords" and empty is None:
            empty = value
    return {
        "permit_root": permit_root or "unknown",
        "empty_passwords": empty or "unknown",
    }


def parse_passwd_status(text: str) -> list:
    """Parse ``passwd -S`` lines into a status word. Dates and hashes are dropped."""
    accounts = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        status = parts[1].upper()
        if status == "NP":
            kind = "none"
        elif status in {"P", "PS"}:
            kind = "set"
        elif status in {"L", "LK"}:
            kind = "locked"
        else:
            continue
        accounts.append({"name": parts[0], "status": kind})
    return accounts


def parse_getent_passwd(text: str) -> dict:
    """Map an account name to its numeric id. Home directories are not kept."""
    users = {}
    for line in (text or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2].isdigit():
            users[parts[0]] = int(parts[2])
    return users


def select_login_accounts(status_rows, passwd_text: str) -> list:
    """Keep root and human accounts that have no password. System accounts stay out."""
    uids = parse_getent_passwd(passwd_text)
    selected = []
    for row in status_rows or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "")
        uid = uids.get(name)
        if not name or uid is None or row.get("status") != "none":
            continue
        if name != "root" and not (1000 <= uid < 60000):
            continue
        selected.append({"name": name, "enabled": True, "password_required": False})
    return selected


def parse_autologin_user(text: str):
    """Return an account name, '' when the key is absent, or None when unread."""
    cleaned = (text or "").strip().strip('"')
    if not cleaned:
        return None
    low = cleaned.lower()
    if "does not exist" in low or "does not contain" in low or low.startswith("the domain"):
        return ""
    if any(mark in cleaned for mark in ("\n", " ", "/", "\\")):
        return ""
    return cleaned


def parse_guest_enabled(text: str):
    """Return True, False, or None when the macOS guest flag could not be read."""
    low = (text or "").strip().lower()
    if not low or "does not exist" in low or "does not contain" in low:
        return None
    if low in {"1", "true", "yes"}:
        return True
    if low in {"0", "false", "no"}:
        return False
    return None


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
    smb1_raw = smb.get("EnableSMB1Protocol")
    smb1 = None if smb1_raw is None else bool(smb1_raw)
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
        "smb1": smb1,
        "autologon": parse_autologon(raw.get("autologon")),
        "uac": parse_uac(raw.get("uac")),
        "local_accounts": parse_local_accounts(raw.get("local_users")),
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
    if record.get("smb1") is True:
        lines.append("SMBv1: on")
    elif record.get("smb1") is False:
        lines.append("SMBv1: off")
    autologon = record.get("autologon") or {}
    if autologon.get("enabled") is True:
        lines.append("Automatic sign-in: on (" + (autologon.get("user") or "an account") + ")")
    elif autologon.get("enabled") is False:
        lines.append("Automatic sign-in: off")
    uac = record.get("uac") or {}
    if uac.get("enabled") == "off":
        lines.append("User Account Control: off")
    elif uac.get("prompt") == "silent":
        lines.append("User Account Control: on, without a prompt")
    elif uac.get("enabled") == "on":
        lines.append("User Account Control: on")
    accounts = record.get("local_accounts") or []
    if any(item.get("guest") and item.get("enabled") for item in accounts if isinstance(item, dict)):
        lines.append("Guest account: enabled")
    optional = [
        item.get("name")
        for item in accounts
        if isinstance(item, dict) and item.get("enabled") and item.get("password_required") is False and item.get("name")
    ]
    if optional:
        lines.append("Accounts with no password required: " + ", ".join(optional))
    never = [
        item.get("name")
        for item in accounts
        if isinstance(item, dict) and item.get("enabled") and item.get("password_never_expires") and item.get("name")
    ]
    if never:
        lines.append("Password never expires: " + ", ".join(never))
    ssh = record.get("ssh") or {}
    if ssh.get("permit_root") not in {None, "", "unknown"}:
        lines.append(f"SSH root login: {ssh['permit_root']}")
    if ssh.get("empty_passwords") not in {None, "", "unknown"}:
        lines.append(f"SSH empty passwords: {ssh['empty_passwords']}")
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


def _read_local_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _linux_login_accounts() -> list:
    status = parse_passwd_status(run_command(["passwd", "-S", "-a"], timeout=8))
    if not status:
        status = parse_passwd_status(run_command(["passwd", "-Sa"], timeout=8))
    return select_login_accounts(status, run_command(["getent", "passwd"], timeout=8))


def _empty_sign_in() -> dict:
    return {
        "smb1": None,
        "autologon": {"enabled": None, "user": ""},
        "uac": {},
        "local_accounts": [],
        "ssh": {"permit_root": "unknown", "empty_passwords": "unknown"},
    }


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
    record.update(_empty_sign_in())
    record["local_accounts"] = _linux_login_accounts()
    record["ssh"] = parse_sshd_config(_read_local_text("/etc/ssh/sshd_config"))
    record["lines"] = _summary_lines(record)
    return record


def collect_macos_baseline() -> dict:
    encryption = parse_filevault(run_command(["fdesetup", "status"], timeout=8))
    volumes = [{"mount": "/", "protection": encryption}] if encryption in {"on", "off"} else []
    user = parse_autologin_user(
        run_command(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"], timeout=8)
    )
    guest = parse_guest_enabled(
        run_command(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"], timeout=8)
    )
    if user:
        autologon = {"enabled": True, "user": user}
    elif user == "":
        autologon = {"enabled": False, "user": ""}
    else:
        autologon = {"enabled": None, "user": ""}
    accounts = []
    if guest is True:
        accounts.append({"name": "Guest", "enabled": True, "guest": True})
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
    record.update(_empty_sign_in())
    record["autologon"] = autologon
    record["local_accounts"] = accounts
    record["ssh"] = parse_sshd_config(_read_local_text("/etc/ssh/sshd_config"))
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
