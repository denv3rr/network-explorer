# os_security.py
# Local firewall and antivirus posture. Nothing here is sent off the machine.

import json
import logging
import platform
import re
import shutil

from baseline import collect_baseline
from netutil import run_command


def _summarize_profiles(profiles: dict) -> dict:
    if not profiles:
        return {"firewall": "unknown", "profiles": {}, "details": ["Firewall state could not be read."]}
    values = set(profiles.values())
    if values == {"on"}:
        firewall = "active"
    elif values == {"off"}:
        firewall = "inactive"
    else:
        firewall = "partial"
    details = [f"{name} profile: {state.upper()}" for name, state in profiles.items()]
    return {"firewall": firewall, "profiles": profiles, "details": details}


def parse_netsh_firewall(text: str) -> dict:
    profiles = {}
    current = None
    for line in (text or "").splitlines():
        match = re.match(r"^\s*(Domain|Private|Public)\s+Profile\s+Settings\s*:", line, re.I)
        if match:
            current = match.group(1).title()
            continue
        if current and re.match(r"^\s*State\s+", line, re.I):
            state = line.split()[-1].strip().upper()
            profiles[current] = "on" if state in {"ON", "ENABLED"} else "off"
            current = None
    return _summarize_profiles(profiles)


def parse_firewall_json(payload) -> dict:
    if not payload:
        return _summarize_profiles({})
    rows = payload if isinstance(payload, list) else [payload]
    profiles = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name") or row.get("name") or "").strip()
        enabled = row.get("Enabled", row.get("enabled"))
        if name:
            profiles[name] = "on" if enabled in (True, "True", "true", 1, "1") else "off"
    return _summarize_profiles(profiles)


def parse_ufw_status(text: str) -> str:
    low = (text or "").lower()
    if "status: inactive" in low:
        return "inactive"
    if "status: active" in low:
        return "active"
    return "unknown"


def parse_firewalld_state(text: str) -> str:
    low = (text or "").strip().lower()
    if low == "running":
        return "active"
    if low in {"not running", "stopped"} or "not running" in low:
        return "inactive"
    return "unknown"


def parse_iptables(text: str) -> str:
    low = (text or "").lower()
    if not text or not text.strip():
        return "unknown"
    if "permission denied" in low or "must be root" in low or "operation not permitted" in low:
        return "unknown"
    rules = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Chain ") or stripped.lower().startswith("target "):
            continue
        rules += 1
    return "active" if rules else "inactive"


def parse_macos_firewall(text: str) -> str:
    low = (text or "").lower()
    if "state = 1" in low or "state=1" in low:
        return "active"
    if "state = 0" in low or "state=0" in low:
        return "inactive"
    if "disabled" in low or "is off" in low:
        return "inactive"
    if re.search(r"\benabled\b", low) or "is on" in low:
        return "active"
    return "unknown"


def parse_av_names(text: str) -> list[str]:
    names = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower() == "displayname":
            continue
        names.append(stripped)
    return names


def parse_av_json(payload) -> list[str]:
    if not payload:
        return []
    rows = payload if isinstance(payload, list) else [payload]
    names = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get("displayName") or row.get("DisplayName") or row.get("displayname")
        if name:
            names.append(str(name))
    return names


def _load_json(text: str):
    cleaned = (text or "").strip().lstrip("\ufeff")
    if not cleaned or cleaned.lower() in {"null", "none"}:
        return None
    return json.loads(cleaned)


def _powershell(script: str, timeout: float = 25) -> str:
    return run_command(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=timeout,
    )


def apply_defender_status(status: dict, data) -> None:
    """Record Defender real-time protection from Get-MpComputerStatus JSON."""
    if not isinstance(data, dict):
        return
    realtime = data.get("RealTimeProtectionEnabled")
    if realtime is True:
        status["defender_realtime"] = "on"
    elif realtime is False:
        status["defender_realtime"] = "off"
        status.setdefault("details", []).append("Microsoft Defender real-time protection is off.")
    if data.get("AntivirusEnabled") is True and status.get("antivirus") == "not_found":
        status["antivirus"] = "detected"
        products = status.setdefault("antivirus_products", [])
        if "Windows Defender" not in products:
            products.append("Windows Defender")
        status.setdefault("details", []).append("Microsoft Defender antivirus is enabled.")


def _check_windows_security():
    status = {"firewall": "unknown", "antivirus": "unknown", "details": [], "profiles": {}}
    parsed = None
    raw = _powershell("Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json -Compress")
    try:
        parsed = parse_firewall_json(_load_json(raw))
    except (ValueError, TypeError):
        parsed = None
    if not parsed or parsed.get("firewall") == "unknown":
        parsed = parse_netsh_firewall(run_command(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=15))
    status["firewall"] = parsed.get("firewall", "unknown")
    status["profiles"] = parsed.get("profiles") or {}
    status["details"].extend(parsed.get("details") or [])

    names = []
    av_raw = _powershell(
        "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
        "| Select-Object displayName | ConvertTo-Json -Compress"
    )
    try:
        names = parse_av_json(_load_json(av_raw))
    except (ValueError, TypeError):
        names = []
    if not names:
        wmic = run_command(
            ["wmic", "/namespace:\\\\root\\securitycenter2", "path", "antivirusproduct", "get", "displayname"],
            timeout=15,
        )
        names = parse_av_names(wmic)
    if names:
        status["antivirus"] = "detected"
        status["antivirus_products"] = names
        status["details"].append("Antivirus products: " + ", ".join(names))
    else:
        status["antivirus"] = "not_found"
        status["antivirus_products"] = []
        status["details"].append("No registered antivirus product was found.")

    defender = _powershell(
        "Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled | ConvertTo-Json -Compress"
    )
    try:
        data = _load_json(defender)
    except (ValueError, TypeError):
        data = None
    apply_defender_status(status, data)
    return status


def _check_linux_security():
    status = {"firewall": "unknown", "details": []}
    if shutil.which("ufw"):
        state = parse_ufw_status(run_command(["ufw", "status"], timeout=10))
        status["firewall"] = state
        status["details"].append(f"UFW status: {state}.")
        return status
    if shutil.which("firewall-cmd"):
        state = parse_firewalld_state(run_command(["firewall-cmd", "--state"], timeout=10))
        status["firewall"] = state
        status["details"].append(f"firewalld: {state}.")
        return status
    if shutil.which("nft"):
        text = run_command(["nft", "list", "ruleset"], timeout=10)
        if "permission denied" in text.lower() or "operation not permitted" in text.lower():
            status["firewall"] = "unknown"
            status["details"].append("nftables could not be read.")
            return status
        state = "active" if text.strip() else "unknown"
        status["firewall"] = state
        status["details"].append("nftables ruleset is present." if text.strip() else "nftables returned no rules.")
        return status
    if shutil.which("iptables"):
        text = run_command(["iptables", "-L"], timeout=10)
        state = parse_iptables(text)
        status["firewall"] = state
        status["details"].append(f"iptables: {state}.")
        return status
    status["details"].append("No supported firewall tool found (ufw, firewalld, nft, iptables).")
    return status


def _check_macos_security():
    status = {"firewall": "unknown", "details": []}
    text = run_command(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=10)
    state = parse_macos_firewall(text)
    status["firewall"] = state
    if state == "active":
        status["details"].append("macOS Application Firewall is enabled.")
    elif state == "inactive":
        status["details"].append("macOS Application Firewall is disabled.")
    else:
        status["details"].append("macOS Application Firewall state could not be read.")
    return status


def check_os_security(output_queue=None, stop_flag=None, **kwargs):
    try:
        if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
            return {"status": "stopped"}

        os_name = platform.system()
        message = f"Running security checks for {os_name}..."
        logging.info(message)
        if output_queue:
            output_queue.put(message)

        if os_name == "Windows":
            data = _check_windows_security()
        elif os_name == "Linux":
            data = _check_linux_security()
        elif os_name == "Darwin":
            data = _check_macos_security()
        else:
            data = {"firewall": "unknown", "note": "OS not fully supported for security checks.", "details": []}

        try:
            baseline = collect_baseline()
        except Exception as exc:
            baseline = {"errors": [str(exc)], "lines": [f"Baseline checks could not run: {exc}"]}
        data["baseline"] = baseline
        for line in baseline.get("lines") or []:
            data.setdefault("details", []).append(line)

        summary = f"  Firewall: {str(data.get('firewall', 'unknown')).upper()}"
        if "antivirus" in data:
            summary += f" | AV: {str(data.get('antivirus')).upper()}"
        logging.info(summary)
        if output_queue:
            output_queue.put(summary)
        for detail in data.get("details") or []:
            logging.info("  -> %s", detail)
            if output_queue:
                output_queue.put(f"  -> {detail}")
        return {"status": "ok", "os": os_name, "data": data}
    except Exception as exc:
        logging.error("os security error: %s", exc)
        if output_queue:
            output_queue.put(f"os security error: {exc}")
        return {"error": str(exc)}
