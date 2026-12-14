# network_scanner.py
# Local interface metadata, neighbor inventory, and optional IP lookup.
# External lookups stay off unless the caller passes allow_external.

import ipaddress
import json
import logging
import os
import platform
import socket
from typing import Any, Dict, List, Optional

import ifaddr
import requests

from netutil import (
    cache_dir,
    detect_connection_type,
    format_interface_address,
    ip_sort_key,
    is_nonpublic_ip,
    local_ipv4,
    normalize_mac,
    parse_default_gateway,
    parse_neighbor_table,
    run_command,
    valid_hostname_or_ip,
)

_OUI_CACHE: Dict[str, str] = {}


def group_interfaces(interfaces: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collapse one row per address into one row per adapter."""
    groups: List[Dict[str, Any]] = []
    index: Dict[str, Dict[str, Any]] = {}
    for item in interfaces or []:
        name = item.get("name") or "?"
        group = index.get(name)
        if group is None:
            group = {"name": name, "type": item.get("type") or "Unknown", "addresses": []}
            index[name] = group
            groups.append(group)
        address = item.get("ip") or "?"
        if item.get("prefix"):
            address = f"{address}/{item['prefix']}"
        group["addresses"].append({"address": address, "family": item.get("family") or ""})
    return groups


def _best_local_ipv4() -> Optional[str]:
    return local_ipv4()


def _detect_connection_type(iface_name: str) -> str:
    return detect_connection_type(iface_name)


def _list_interfaces() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        for adapter in ifaddr.get_adapters():
            name = adapter.nice_name or adapter.name or "Unknown"
            for ip in adapter.ips:
                raw = getattr(ip, "ip", "")
                addr_text = format_interface_address(raw)
                try:
                    parsed = ipaddress.ip_address(addr_text)
                except ValueError:
                    parsed = None
                # APIPA addresses appear on adapters that have no DHCP lease.
                if isinstance(parsed, ipaddress.IPv4Address) and parsed.is_link_local:
                    continue
                if parsed is not None and parsed.is_unspecified:
                    continue
                if getattr(ip, "is_IPv6", False) or isinstance(raw, (tuple, list)) or ":" in addr_text:
                    family = "IPv6"
                else:
                    family = "IPv4"
                out.append(
                    {
                        "name": name,
                        "ip": addr_text,
                        "family": family,
                        "prefix": getattr(ip, "network_prefix", None),
                        "type": detect_connection_type(name),
                    }
                )
    except Exception as exc:
        logging.debug("ifaddr error: %s", exc)
    out.sort(key=lambda item: (item["name"].lower(), ip_sort_key(item["ip"])))
    return out


def _default_gateway() -> Optional[str]:
    system = platform.system()
    if system == "Windows":
        gateway = parse_default_gateway(run_command(["route", "print", "-4"], timeout=10))
        if gateway:
            return gateway
        return parse_default_gateway(run_command(["ipconfig"], timeout=10))
    if system == "Linux":
        return parse_default_gateway(run_command(["ip", "route"], timeout=8))
    return parse_default_gateway(run_command(["netstat", "-rn"], timeout=8))


def _oui_cache_path() -> str:
    return os.path.join(cache_dir(), "oui-cache.json")


def _load_oui_cache() -> Dict[str, str]:
    try:
        with open(_oui_cache_path(), encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            return {str(key): str(value) for key, value in data.items()}
    except (OSError, ValueError):
        pass
    return {}


def _save_oui_cache(cache: Dict[str, str]) -> None:
    try:
        os.makedirs(cache_dir(), exist_ok=True)
        path = _oui_cache_path()
        temporary = path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(cache, handle)
        os.replace(temporary, path)
    except OSError:
        logging.debug("oui cache write failed", exc_info=True)


def _lookup_mac_vendor(
    mac_address: str,
    allow_external: bool,
    session: Optional[requests.Session] = None,
    disk_cache: Optional[Dict[str, str]] = None,
) -> str:
    """Resolve a vendor from the local cache, then from macvendors.co when allowed."""
    norm = normalize_mac(mac_address)
    if not norm:
        return "Unknown"
    oui = norm[:8]
    if oui in _OUI_CACHE:
        return _OUI_CACHE[oui]
    disk = disk_cache if disk_cache is not None else _load_oui_cache()
    if oui in disk:
        _OUI_CACHE[oui] = disk[oui]
        return disk[oui]
    if not allow_external:
        return "Unknown"
    try:
        sess = session or requests.Session()
        response = sess.get(f"https://macvendors.co/api/{norm}", timeout=3)
        if response.ok:
            company = ((response.json().get("result") or {}).get("company"))
            if company:
                _OUI_CACHE[oui] = str(company)
                disk[oui] = str(company)
                return str(company)
    except Exception:
        logging.debug("vendor lookup failed", exc_info=True)
    return "Unknown"


def get_network_devices(
    allow_external: bool = False,
    session: Optional[requests.Session] = None,
) -> Dict[str, List[Dict[str, str]]]:
    """Read the neighbor table. Vendor names are cached and stay local unless requested."""
    command = ["arp", "-a"] if platform.system() == "Windows" else ["ip", "neigh"]
    parsed = parse_neighbor_table(run_command(command, timeout=10))
    disk = _load_oui_cache()
    http = session or (requests.Session() if allow_external else None)
    before = dict(disk)
    for bucket in ("IPv4", "IPv6"):
        for item in parsed[bucket]:
            item["vendor"] = _lookup_mac_vendor(
                item["mac"],
                allow_external=allow_external,
                session=http,
                disk_cache=disk,
            )
    if disk != before:
        _save_oui_cache(disk)
    return parsed


def lookup_target_ip(
    target: str,
    allow_external: bool = False,
    session: Optional[requests.Session] = None,
) -> Dict[str, Any]:
    """Resolve a target. Private and non-routable addresses are not sent to a lookup service."""
    target = (target or "").strip()
    if not target:
        return {"error": "No target provided."}
    if "/" in target:
        return {"error": "CIDR targets are not supported."}
    bare = target.strip("[]")
    if not valid_hostname_or_ip(bare):
        return {"error": f"Invalid target: {target}"}

    try:
        import ipaddress

        target_ip = str(ipaddress.ip_address(bare.split("%", 1)[0]))
    except ValueError:
        try:
            target_ip = socket.gethostbyname(bare)
        except OSError:
            return {"error": f"Could not resolve domain: {target}"}

    if is_nonpublic_ip(target_ip):
        return {
            "target": target,
            "resolved_ip": target_ip,
            "scope": "non-public",
            "note": "This address is private, loopback, or otherwise non-routable. No external lookup was sent.",
        }
    if not allow_external:
        return {
            "error": "External lookups disabled. Use --external to enable.",
            "target": target,
            "resolved_ip": target_ip,
        }

    try:
        sess = session or requests.Session()
        response = sess.get(f"https://ipapi.co/{target_ip}/json/", timeout=5)
        if not response.ok:
            return {"error": f"API request failed code {response.status_code}", "target": target, "resolved_ip": target_ip}
        payload = response.json()
        if payload.get("error"):
            return {"error": payload.get("reason", "Lookup failed"), "target": target, "resolved_ip": target_ip}
        return {
            "target": target,
            "resolved_ip": target_ip,
            "scope": "public",
            "isp": payload.get("org"),
            "org": payload.get("org"),
            "as": payload.get("asn"),
            "city": payload.get("city"),
            "country": payload.get("country_name"),
            "lat": payload.get("latitude"),
            "lon": payload.get("longitude"),
            "timezone": payload.get("timezone"),
        }
    except Exception as exc:
        return {"error": str(exc), "target": target, "resolved_ip": target_ip}


def _public_ip_geo(allow_external: bool = False, session: Optional[requests.Session] = None) -> Optional[Dict[str, Any]]:
    if not allow_external:
        return None
    try:
        sess = session or requests.Session()
        response = sess.get("https://ipapi.co/json/", timeout=3)
        if not response.ok:
            return None
        payload = response.json()
        if payload.get("error"):
            return None
        return {
            "ip": payload.get("ip"),
            "isp": payload.get("org"),
            "asn": payload.get("asn"),
            "city": payload.get("city"),
            "region": payload.get("region"),
            "country": payload.get("country_name"),
            "lat": payload.get("latitude"),
            "lon": payload.get("longitude"),
        }
    except Exception:
        logging.debug("public ip lookup failed", exc_info=True)
        return None


def get_quick_identity(allow_external: bool = False) -> Dict[str, Any]:
    local_ip = local_ipv4()
    public = _public_ip_geo(allow_external=allow_external)
    conn_type = "Unknown"
    if local_ip:
        try:
            for adapter in ifaddr.get_adapters():
                for ip in adapter.ips:
                    if str(ip.ip) == local_ip:
                        conn_type = detect_connection_type(adapter.nice_name or adapter.name or "")
                        break
        except Exception:
            logging.debug("connection type lookup failed", exc_info=True)
    return {
        "local_ip": local_ip,
        "public": public,
        "connection_type": conn_type,
        "hostname": socket.gethostname(),
    }


def run_network_metadata_scan(output_queue=None, stop_flag=None, allow_external: bool = False, **kwargs):
    try:
        if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
            return {"status": "stopped"}

        hostname = socket.gethostname()
        os_name = platform.platform()
        local_ip = local_ipv4()
        interfaces = _list_interfaces()
        gateway = _default_gateway()
        public = _public_ip_geo(allow_external=allow_external)
        conn_type = "Unknown"
        for iface in interfaces:
            if iface.get("ip") == local_ip:
                conn_type = iface.get("type") or "Unknown"
                break

        message = f"Host: {hostname} | Local: {local_ip} | OS: {os_name}"
        logging.info(message)
        if output_queue:
            output_queue.put(message)
        return {
            "hostname": hostname,
            "os": os_name,
            "local_ip": local_ip,
            "connection_type": conn_type,
            "interfaces": interfaces,
            "interface_groups": group_interfaces(interfaces),
            "gateway": gateway,
            "public": public,
        }
    except Exception as exc:
        logging.error("network metadata error: %s", exc)
        if output_queue:
            output_queue.put(f"network metadata error: {exc}")
        return {"error": str(exc)}
