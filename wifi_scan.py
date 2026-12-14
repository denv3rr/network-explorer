# wifi_scan.py
# Read the local Wi-Fi scan cache on Windows, Linux, and macOS.
# Geolocation is optional, off by default, and reported once for the scan.

import logging
import os
import platform
import re
from typing import Any, Optional

import ifaddr
import requests

from netutil import run_command


def _svc_running_windows(name: str) -> Optional[bool]:
    out = run_command(["sc", "query", name], timeout=8)
    if not out:
        return None
    if "RUNNING" in out:
        return True
    if "STOPPED" in out:
        return False
    return None


def _is_admin_windows() -> Optional[bool]:
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def parse_windows_interfaces(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        match = re.match(r"^\s*Name\s*:\s*(.+)$", line, flags=re.I)
        if match:
            names.append(match.group(1).strip())
    return names


def parse_windows_netsh_networks(text: str) -> list[dict[str, Any]]:
    """Parse ``netsh wlan show networks mode=bssid``.

    Signal and channel are kept from the strongest BSSID of each SSID block.
    """
    networks = []
    current = None
    ssid_re = re.compile(r"^\s*SSID\s+\d+\s*:\s*(.*)$", re.I)
    bssid_re = re.compile(r"^\s*BSSID\s+\d+\s*:\s*([0-9A-Fa-f:]{17})", re.I)
    sig_re = re.compile(r"^\s*Signal\s*:\s*(\d+)%", re.I)
    chan_re = re.compile(r"^\s*Channel\s*:\s*(\d+)", re.I)
    auth_re = re.compile(r"^\s*Authentication\s*:\s*(.*)$", re.I)

    def finish(item):
        if not item:
            return
        item.pop("_signal_is_latest", None)
        networks.append(item)

    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        match = ssid_re.match(line)
        if match:
            finish(current)
            current = {"ssid": match.group(1).rstrip(), "bssids": [], "signal": None, "channel": None}
            continue
        if current is None:
            continue
        match = bssid_re.match(line)
        if match:
            current["bssids"].append(match.group(1).lower())
            continue
        match = sig_re.match(line)
        if match:
            signal = int(match.group(1))
            previous = current.get("signal")
            current["_signal_is_latest"] = previous is None or signal >= previous
            if current["_signal_is_latest"]:
                current["signal"] = signal
            continue
        match = chan_re.match(line)
        if match and current.get("_signal_is_latest", True):
            current["channel"] = int(match.group(1))
            continue
        match = auth_re.match(line)
        if match and not current.get("auth"):
            current["auth"] = match.group(1).strip()
    finish(current)
    return networks


def _active_wired_hint() -> Optional[str]:
    try:
        for adapter in ifaddr.get_adapters():
            name = (adapter.nice_name or adapter.name or "").lower()
            is_wifi = any(token in name for token in ("wi-fi", "wifi", "wlan", "wireless"))
            for ip in adapter.ips:
                addr = str(ip.ip)
                if ":" in addr or addr.startswith("169.254.") or addr.startswith("127."):
                    continue
                if not is_wifi:
                    return f"Wired connection active ({adapter.nice_name or adapter.name}: {addr})"
    except Exception:
        logging.debug("wired hint failed", exc_info=True)
    return None


def _adapter_lines() -> list[str]:
    lines = []
    try:
        for adapter in ifaddr.get_adapters():
            name = adapter.nice_name or adapter.name or "Unknown"
            addrs = [str(ip.ip) for ip in adapter.ips if ":" not in str(ip.ip)]
            if addrs:
                lines.append(f"Adapter: {name} | IPv4: {', '.join(addrs)}")
    except Exception:
        logging.debug("adapter list failed", exc_info=True)
    return lines


def _split_nmcli(line: str) -> list[str]:
    """Split an ``nmcli -t`` line on unescaped colons and unescape ``\\`` sequences."""
    parts = []
    buf = []
    index = 0
    while index < len(line):
        if line[index] == "\\" and index + 1 < len(line):
            buf.append(line[index + 1])
            index += 2
            continue
        if line[index] == ":":
            parts.append("".join(buf))
            buf = []
            index += 1
            continue
        buf.append(line[index])
        index += 1
    parts.append("".join(buf))
    return parts


def parse_nmcli(text: str) -> list[dict[str, Any]]:
    nets = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = _split_nmcli(line)
        if len(parts) < 5:
            continue
        ssid, bssid, chan, sig, sec = parts[:5]
        nets.append(
            {
                "ssid": ssid,
                "bssids": [bssid.lower()] if bssid else [],
                "channel": int(chan) if chan.isdigit() else None,
                "signal": int(sig) if sig.isdigit() else None,
                "auth": sec,
            }
        )
    return _merge_by_ssid(nets)


def parse_airport(text: str) -> list[dict[str, Any]]:
    nets = []
    header = True
    for line in text.splitlines():
        if header:
            header = False
            continue
        if not line.strip():
            continue
        try:
            parts = re.split(r"\s{2,}", line.strip())
            if len(parts) < 2:
                continue
            ssid, bssid = parts[0], parts[1].lower()
            rssi = parts[2] if len(parts) > 2 else "-90"
            chan = parts[3] if len(parts) > 3 else "0"
            signal = 2 * (int(rssi) + 100) if rssi.lstrip("-").isdigit() else None
            if signal is not None:
                signal = max(0, min(100, signal))
            channel_text = chan.split(",")[0]
            channel = int(channel_text) if channel_text.isdigit() else None
            nets.append({"ssid": ssid, "bssids": [bssid], "signal": signal, "channel": channel})
        except Exception:
            continue
    return _merge_by_ssid(nets)


def _merge_by_ssid(items: list[dict]) -> list[dict]:
    merged = {}
    order = []
    for index, network in enumerate(items):
        ssid = network.get("ssid") or ""
        if ssid:
            key = ssid
        else:
            bssids = network.get("bssids") or []
            key = "hidden:" + (bssids[0] if bssids else str(index))
        if key not in merged:
            item = {**network, "ssid": ssid or "<hidden>"}
            item["bssids"] = list(network.get("bssids") or [])
            merged[key] = item
            order.append(key)
            continue
        current = merged[key]
        current["bssids"] = sorted(set(current["bssids"]) | set(network.get("bssids") or []))
        if network.get("auth") and not current.get("auth"):
            current["auth"] = network["auth"]
        signal = network.get("signal")
        previous = current.get("signal")
        if isinstance(signal, (int, float)) and (not isinstance(previous, (int, float)) or signal > previous):
            current["signal"] = signal
            if network.get("channel"):
                current["channel"] = network["channel"]
        elif not current.get("channel") and network.get("channel"):
            current["channel"] = network["channel"]
    return [merged[key] for key in order]


def sort_networks(networks: list[dict]) -> list[dict]:
    def key(network):
        signal = network.get("signal")
        if isinstance(signal, (int, float)):
            return (1, float(signal))
        return (0, 0.0)

    return sorted(networks, key=key, reverse=True)


def _post_json(url, payload, timeout=5):
    try:
        return requests.post(url, json=payload, timeout=timeout)
    except Exception as exc:
        logging.debug("HTTP POST %s failed: %s", url, exc)
        return None


def geolocate_bssids(bssids: list[str], allow_external: bool) -> Optional[dict]:
    if not bssids or not allow_external:
        return None
    mls = os.getenv("MLS_API_KEY")
    google_key = os.getenv("GOOGLE_GEO_API_KEY")
    if mls:
        response = _post_json(
            f"https://location.services.mozilla.com/v1/geolocate?key={mls}",
            {"wifiAccessPoints": [{"macAddress": bssid} for bssid in bssids]},
        )
        if response is not None and response.ok:
            return response.json()
    if google_key:
        response = _post_json(
            f"https://www.googleapis.com/geolocation/v1/geolocate?key={google_key}",
            {"wifiAccessPoints": [{"macAddress": bssid} for bssid in bssids]},
        )
        if response is not None and response.ok:
            return response.json()
    return None


def geolocate_ip_fallback(allow_external: bool) -> Optional[dict]:
    if not allow_external:
        return None
    try:
        response = requests.get("https://ipapi.co/json/", timeout=4)
        if response.ok:
            payload = response.json()
            if payload.get("latitude") and payload.get("longitude"):
                return {"location": {"lat": payload["latitude"], "lng": payload["longitude"]}, "accuracy": None}
    except Exception:
        logging.debug("ip geolocation failed", exc_info=True)
    return None


def _emit_diag(lines: list[str], output_queue) -> None:
    for line in lines:
        if output_queue:
            output_queue.put(line)
        else:
            print(line)


def scan_wifi(
    wifi_interface: Optional[str] = None,
    output_queue=None,
    stop_flag=None,
    do_geolocation: bool = False,
    allow_external: bool = False,
    diag: bool = False,
    **_ignore,
) -> dict[str, Any]:
    if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
        return {"status": "stopped", "networks": []}

    osname = platform.system()
    networks: list[dict] = []
    result: dict[str, Any] = {"status": "ok", "networks": networks}
    logging.info("Starting Wi-Fi scan...")
    if output_queue:
        output_queue.put("Scanning Wi-Fi networks...")

    try:
        if osname == "Windows":
            lfsvc = _svc_running_windows("lfsvc")
            wlan = _svc_running_windows("WlanSvc")
            admin = _is_admin_windows()
            int_text = run_command(["netsh", "wlan", "show", "interfaces"], timeout=20)
            names = parse_windows_interfaces(int_text)
            if wifi_interface:
                names = [wifi_interface]
            result["interfaces"] = names
            if diag:
                diag_lines = ["--- Wi-Fi diag (Windows) ---", *("  " + line for line in int_text.splitlines())]
                diag_lines.extend("  " + line for line in _adapter_lines())
                wired = _active_wired_hint()
                if wired:
                    diag_lines.append("  " + wired)
                _emit_diag(diag_lines, output_queue)
            if not names:
                message = "No wireless interfaces detected."
                result.update(status="no_adapter", note=message, reason="no_interface", networks=[])
                if output_queue:
                    output_queue.put(message)
                return result

            all_errors = []
            saw_admin_error = False
            saw_location_error = False
            for name in names:
                out = run_command(["netsh", "wlan", "show", "networks", f"interface={name}", "mode=Bssid"], timeout=30)
                if diag:
                    _emit_diag(
                        [f"--- netsh show networks for '{name}' ---", *("  " + line for line in (out or "").splitlines())],
                        output_queue,
                    )
                lower = (out or "").lower()
                needs_location = "location permission" in lower or "ms-settings:privacy-location" in lower
                needs_admin = "requires elevation" in lower or "access is denied" in lower
                if needs_location or needs_admin:
                    reason = []
                    if needs_location:
                        reason.append("Location services disabled")
                        saw_location_error = True
                    if needs_admin or admin is False:
                        reason.append("Not elevated (Run as Administrator)")
                        saw_admin_error = True
                    all_errors.append(", ".join(reason))
                networks.extend(parse_windows_netsh_networks(out or ""))

            networks = _merge_by_ssid(networks)
            if not networks:
                note_bits = []
                if wlan is False:
                    note_bits.append("WLAN AutoConfig service is STOPPED")
                if lfsvc is False:
                    note_bits.append("Geolocation service (lfsvc) is STOPPED")
                if saw_admin_error:
                    note_bits.append("Not running elevated (Administrator)")
                if saw_location_error:
                    note_bits.append("Location services disabled")
                if not note_bits and all_errors:
                    note_bits.append("; ".join(all_errors))
                if not note_bits and re.search(r"State\s*:\s*disconnected", int_text, re.I):
                    note_bits.append("Wi-Fi adapter is disconnected")
                wired = _active_wired_hint()
                if wired:
                    note_bits.append(wired)
                reason = "; ".join(note_bits) if note_bits else "No scanable networks returned by netsh"
                message = f"Wi-Fi scan returned no data — {reason}."
                result.update(status="ok_empty", note=message, reason=reason, networks=[])
                if output_queue:
                    output_queue.put(message)
                return result

        elif osname == "Linux":
            command = ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"]
            if wifi_interface:
                command.extend(["ifname", wifi_interface])
            text = run_command(command, timeout=30)
            if text.strip():
                networks = parse_nmcli(text)
            else:
                message = "nmcli returned no data (no adapter, rfkill, or permissions)."
                result.update(status="no_adapter", note=message, reason="nmcli_empty", networks=[])
                if output_queue:
                    output_queue.put(message)
                return result

        elif osname == "Darwin":
            airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
            text = run_command([airport, "-s"], timeout=30)
            if text.strip():
                networks = parse_airport(text)
            else:
                message = "airport returned no data."
                result.update(status="no_adapter", note=message, reason="airport_empty", networks=[])
                if output_queue:
                    output_queue.put(message)
                return result
        else:
            message = f"Wi-Fi scan not supported on {osname}."
            result.update(status="unsupported", note=message, reason="os_unsupported", networks=[])
            if output_queue:
                output_queue.put(message)
            return result

        networks = sort_networks(networks)
        if do_geolocation and not allow_external:
            message = "Geolocation requested but external lookups are disabled."
            result["geolocation_note"] = message
            logging.info(message)
            if output_queue:
                output_queue.put(message)
        elif do_geolocation and networks:
            if output_queue:
                output_queue.put("Performing geolocation lookup...")
            bssids = sorted({bssid for network in networks for bssid in (network.get("bssids") or [])})
            geo = geolocate_bssids(bssids, allow_external=allow_external)
            method = "wifi"
            if not geo:
                geo = geolocate_ip_fallback(allow_external=allow_external)
                method = "ip"
            if geo and isinstance(geo.get("location"), dict):
                result["geolocation"] = {
                    "location": geo["location"],
                    "accuracy_m": geo.get("accuracy"),
                    "method": method,
                }

        for network in networks:
            ssid = network.get("ssid") or "<hidden>"
            signal = network.get("signal")
            channel = network.get("channel")
            line = (
                f"SSID='{ssid}'  BSSIDs={len(network.get('bssids') or [])}  "
                f"Signal={signal if signal is not None else '?'}%  Ch={channel if channel else '?'}"
            )
            logging.info(line)
            if output_queue:
                output_queue.put(line)

        result["networks"] = networks
        result["count"] = len(networks)
        result["status"] = "ok" if networks else "ok_empty"
        return result
    except Exception as exc:
        logging.error("wifi scan error: %s", exc)
        if output_queue:
            output_queue.put(f"wifi scan error: {exc}")
        return {"status": "error", "error": str(exc), "networks": []}
