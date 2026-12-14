"""Local environment checks. This does not scan hosts."""

import importlib
import platform
import sys

from netutil import run_command


def evaluate_doctor(facts: dict) -> dict:
    checks = []
    python = tuple(facts.get("python") or (0, 0))
    version = ".".join(str(part) for part in python[:3]) if python else "unknown"
    checks.append(
        {
            "name": "Python",
            "status": "ok" if python[:2] >= (3, 9) else "fail",
            "detail": version,
        }
    )
    for name, present in (facts.get("modules") or {}).items():
        checks.append(
            {
                "name": f"Module {name}",
                "status": "ok" if present else "fail",
                "detail": "importable" if present else "not installed",
            }
        )
    if facts.get("platform") == "Windows":
        admin = facts.get("admin")
        if admin is True:
            checks.append({"name": "Administrator", "status": "ok", "detail": "This process is elevated."})
        elif admin is False:
            checks.append(
                {
                    "name": "Administrator",
                    "status": "warn",
                    "detail": "Not elevated. A Wi-Fi scan on Windows often needs Administrator and Location services.",
                }
            )
        wlan = facts.get("wlan")
        if wlan is True:
            checks.append({"name": "WLAN service", "status": "ok", "detail": "WlanSvc is running."})
        elif wlan is False:
            checks.append({"name": "WLAN service", "status": "warn", "detail": "WlanSvc is stopped."})
    backend = facts.get("bluetooth_backend")
    if isinstance(backend, dict) and backend.get("status"):
        checks.append(
            {
                "name": "Bluetooth",
                "status": backend.get("status") or "warn",
                "detail": backend.get("detail") or "",
            }
        )
    writable = facts.get("log_dir_writable")
    if writable is True:
        checks.append({"name": "Log directory", "status": "ok", "detail": facts.get("log_dir") or "writable"})
    elif writable is False:
        checks.append({"name": "Log directory", "status": "warn", "detail": "The log directory is not writable."})
    return {"ok": not any(item["status"] == "fail" for item in checks), "checks": checks}


def _module_present(name: str) -> bool:
    try:
        importlib.import_module(name)
        return True
    except Exception:
        return False


def _is_admin_windows():
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def gather_facts(log_dir: str = "") -> dict:
    facts = {
        "python": tuple(sys.version_info[:3]),
        "platform": platform.system(),
        "modules": {
            name: _module_present(name)
            for name in ("requests", "ifaddr", "texttable", "bleak", "colorama")
        },
        "log_dir": log_dir,
    }
    if log_dir:
        facts["log_dir_writable"] = _can_write(log_dir)
    if facts["platform"] == "Windows":
        facts["admin"] = _is_admin_windows()
        try:
            from bluetooth_scan import windows_bluetooth_backend

            note = windows_bluetooth_backend()
            facts["bluetooth_backend"] = {
                "status": "warn" if note else "ok",
                "detail": note or "WinRT backend importable",
            }
        except Exception as exc:
            facts["bluetooth_backend"] = {"status": "warn", "detail": f"Bluetooth check could not run ({exc})."}
        text = run_command(["sc", "query", "WlanSvc"], timeout=8)
        if "RUNNING" in text:
            facts["wlan"] = True
        elif "STOPPED" in text:
            facts["wlan"] = False
    return facts


def _can_write(path: str) -> bool:
    import os

    probe = os.path.join(path, ".nex-write-test")
    try:
        os.makedirs(path, exist_ok=True)
        with open(probe, "w", encoding="utf-8") as handle:
            handle.write("ok")
        os.remove(probe)
        return True
    except OSError:
        return False
