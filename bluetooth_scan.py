# bluetooth_scan.py
# Synchronous wrapper around a short Bleak advertisement scan.

import asyncio
import logging
import platform
import sys
from pathlib import Path
from typing import Optional

from netutil import json_safe

try:
    from bleak import BleakScanner

    BLEAK_AVAILABLE = True
except ImportError:
    BLEAK_AVAILABLE = False


def _rssi(value):
    return value if isinstance(value, int) else None


def _from_device(device, adv=None) -> dict:
    name = getattr(device, "name", None) or "Unknown"
    rssi = _rssi(getattr(device, "rssi", None))
    metadata = getattr(device, "metadata", None)
    manufacturer = {}
    service_data = {}
    if adv is not None:
        name = getattr(device, "name", None) or getattr(adv, "local_name", None) or "Unknown"
        rssi = _rssi(getattr(adv, "rssi", None))
        if rssi is None:
            rssi = _rssi(getattr(device, "rssi", None))
        service_data = getattr(adv, "service_data", None) or {}
        manufacturer = getattr(adv, "manufacturer_data", None) or {}
    return {
        "name": name or "Unknown",
        "address": getattr(device, "address", "?"),
        "rssi": rssi,
        "metadata": json_safe(service_data if adv is not None else (metadata or {})),
        "manufacturer_data": json_safe(manufacturer),
    }


def normalize_discovery(found) -> list[dict]:
    """Turn Bleak's dict or list result into unique, strongest-signal records."""
    items = []
    if isinstance(found, dict):
        values = list(found.values())
    elif isinstance(found, list):
        values = list(found)
    else:
        values = []
    for value in values:
        if isinstance(value, tuple) and len(value) >= 2:
            items.append(_from_device(value[0], value[1]))
        elif hasattr(value, "address"):
            items.append(_from_device(value))
    unique = {}
    for item in items:
        previous = unique.get(item["address"])
        if previous is None:
            unique[item["address"]] = item
            continue
        if item["rssi"] is not None and (previous["rssi"] is None or item["rssi"] > previous["rssi"]):
            unique[item["address"]] = item
    return sorted(unique.values(), key=lambda item: (item["rssi"] is None, -(item["rssi"] or 0), str(item["address"])))


def _async_scan_wrapper(duration=5.0):
    async def perform():
        return await BleakScanner.discover(timeout=duration, return_adv=True)

    try:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            return asyncio.run_coroutine_threadsafe(perform(), loop).result()
        return asyncio.run(perform())
    except Exception as exc:
        logging.error("Async scan loop error: %s", exc)
        return {"error": str(exc)}


def describe_bluetooth_backend(exc, extension_tags, python_version) -> str:
    """Explain a Windows Bleak backend that cannot be imported."""
    major, minor = int(python_version[0]), int(python_version[1])
    running = f"cp{major}{minor}"
    tags = [str(tag) for tag in extension_tags if tag]
    if tags and not any(running in tag for tag in tags):
        return (
            f"Bluetooth needs a WinRT build for Python {major}.{minor}. "
            f"The installed extension is for {', '.join(tags)}."
        )
    text = str(exc).strip() or exc.__class__.__name__
    return f"Bluetooth WinRT backend is not usable ({text})."


def windows_bluetooth_backend() -> Optional[str]:
    """Return a note when the Windows WinRT backend cannot be imported."""
    if platform.system() != "Windows":
        return None
    try:
        import winrt.windows.devices.bluetooth.advertisement  # noqa: F401

        return None
    except Exception as exc:
        tags = []
        try:
            import winrt

            root = Path(next(iter(winrt.__path__)))
            for path in root.glob("_winrt*.pyd"):
                parts = path.name.split(".")
                if len(parts) >= 2:
                    tags.append(parts[1])
        except Exception:
            tags = []
        return describe_bluetooth_backend(exc, sorted(set(tags)), sys.version_info)


def _duration_seconds(duration) -> float:
    try:
        seconds = float(duration if duration is not None else 5)
    except (TypeError, ValueError):
        seconds = 5.0
    return min(30.0, max(1.0, seconds))


def scan_bluetooth(output_queue=None, stop_flag=None, duration=None, **kwargs):
    if not BLEAK_AVAILABLE:
        message = "Module 'bleak' not found. Install with: pip install bleak"
        logging.error(message)
        if output_queue:
            output_queue.put(message)
        return {"status": "unavailable", "error": "missing_dependency", "note": message, "devices": [], "count": 0}

    note = windows_bluetooth_backend()
    if note:
        logging.warning(note)
        if output_queue:
            output_queue.put(note)
        return {"status": "unavailable", "error": "backend_unavailable", "note": note, "devices": [], "count": 0}

    if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
        return {"status": "stopped", "devices": [], "count": 0}

    seconds = _duration_seconds(kwargs.get("duration", duration))
    logging.info("Starting Bluetooth scan (%.0fs)...", seconds)
    if output_queue:
        output_queue.put(f"Scanning Bluetooth devices ({seconds:.0f}s)...")

    try:
        found = _async_scan_wrapper(duration=seconds)
        if isinstance(found, dict) and found.get("error") and "devices" not in found and len(found) == 1:
            return {"status": "unavailable", "error": found["error"], "devices": [], "count": 0}
        results = normalize_discovery(found)
        for device in results:
            line = f"  [BLE] {device['name']} ({device['address']}) Signal: {device['rssi']}dBm"
            logging.info(line)
            if output_queue:
                output_queue.put(line)
        summary = f"Bluetooth scan finished. Found {len(results)} devices."
        if output_queue:
            output_queue.put(summary)
        return {"status": "ok", "devices": results, "count": len(results)}
    except Exception as exc:
        logging.error("Bluetooth scan error: %s", exc)
        if output_queue:
            output_queue.put(f"Bluetooth scan error: {exc}")
        return {"status": "unavailable", "error": str(exc), "devices": [], "count": 0}
