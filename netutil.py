"""Shared helpers for Network Explorer.

These functions are pure or thin command wrappers. They do not probe remote services.
"""

import ipaddress
import logging
import os
import re
import socket
import subprocess
from typing import Any, Optional

__version__ = "2.2.0"

SERVICE_NAMES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "submissions",
    587: "submission",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    1883: "mqtt",
    2049: "nfs",
    2375: "docker",
    3306: "mysql",
    3389: "rdp",
    5432: "postgres",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    6443: "kubernetes",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def default_worker_count() -> int:
    return min(128, max(16, (os.cpu_count() or 4) * 4))


def run_command(cmd: list[str], timeout: float = 15) -> str:
    """Run a local command and return its text. Failures return an empty string."""
    kwargs = {
        "capture_output": True,
        "text": True,
        "errors": "replace",
        "timeout": timeout,
        "check": False,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(cmd, **kwargs)
    except (OSError, subprocess.SubprocessError) as exc:
        logging.debug("command failed %s: %s", cmd, exc)
        return ""
    text = result.stdout or ""
    if not text.strip() and result.stderr:
        return result.stderr
    return text


def cache_dir() -> str:
    base = (
        os.environ.get("LOCALAPPDATA")
        or os.environ.get("XDG_CACHE_HOME")
        or os.path.join(os.path.expanduser("~"), ".cache")
    )
    return os.path.join(base, "network-explorer")


def normalize_mac(mac: str) -> str:
    hexdigits = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(hexdigits) != 12:
        return ""
    hexdigits = hexdigits.lower()
    return ":".join(hexdigits[i : i + 2] for i in range(0, 12, 2))


def is_junk_mac(mac: str) -> bool:
    norm = normalize_mac(mac)
    if not norm or norm == "00:00:00:00:00:00" or norm == "ff:ff:ff:ff:ff:ff":
        return True
    if norm.startswith("01:00:5e") or norm.startswith("33:33:"):
        return True
    return False


def _ip_or_none(value: str):
    token = (value or "").split("%", 1)[0].strip("[]")
    try:
        return ipaddress.ip_address(token)
    except ValueError:
        return None


def is_discovery_junk(ip: str) -> bool:
    addr = _ip_or_none(ip)
    if addr is None:
        return True
    if (
        addr.is_loopback
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_link_local
        or addr.is_reserved
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and int(addr) == 0xFFFFFFFF:
        return True
    return False


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def is_global_ip(value: str) -> bool:
    """True only for a parsed address on the public internet.

    Shared CGNAT space and a name such as ``dns.google`` are not public
    addresses. ``is_global`` is false for shared space on current Python;
    the network check keeps that true on older ones too.
    """
    addr = _ip_or_none(value)
    if addr is None or not addr.is_global:
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT:
        return False
    return True


def is_nonpublic_ip(value: str) -> bool:
    addr = _ip_or_none(value)
    if addr is None:
        return False
    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def ip_sort_key(ip: str):
    addr = _ip_or_none(ip)
    if addr is None:
        return (2, ip)
    family = 0 if isinstance(addr, ipaddress.IPv4Address) else 1
    return (family, int(addr))


def valid_hostname_or_ip(host: str) -> bool:
    host = (host or "").strip().strip("[]")
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        return False
    if "/" in host or "\\" in host:
        return False
    if _ip_or_none(host) is not None:
        return True
    if host.endswith("."):
        host = host[:-1]
    if not host:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[A-Za-z0-9-]+", label):
            return False
    return True


def parse_host_list(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    hosts = []
    for part in str(raw).split(","):
        host = part.strip()
        if not host:
            continue
        if "/" in host:
            raise ValueError(f"CIDR targets are not supported ({host}). Pass explicit hosts.")
        bare = host.strip("[]")
        if not valid_hostname_or_ip(bare):
            raise ValueError(f"Invalid host: {host}")
        hosts.append(bare)
    return hosts


def parse_port_spec(spec: str) -> list[int]:
    """Parse '80', '22,80,443', '1-1024', or '22,8000-8005'."""
    if spec is None or not str(spec).strip():
        raise ValueError("Port specification is empty.")
    ports: list[int] = []
    seen = set()
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bits = part.split("-")
            if len(bits) != 2 or not bits[0].strip() or not bits[1].strip():
                raise ValueError(f"Invalid port range: {part}")
            try:
                start = int(bits[0])
                end = int(bits[1])
            except ValueError as exc:
                raise ValueError(f"Invalid port range: {part}") from exc
            if start > end:
                raise ValueError(f"Invalid port range: {part}")
            if start < 1 or end > 65535:
                raise ValueError(f"Ports must be between 1 and 65535: {part}")
            values = range(start, end + 1)
        else:
            try:
                number = int(part)
            except ValueError as exc:
                raise ValueError(f"Invalid port: {part}") from exc
            if number < 1 or number > 65535:
                raise ValueError(f"Ports must be between 1 and 65535: {part}")
            values = (number,)
        for number in values:
            if number not in seen:
                seen.add(number)
                ports.append(number)
    if not ports:
        raise ValueError("Port specification is empty.")
    return ports


def parse_default_gateway(text: str) -> Optional[str]:
    """Pick the first usable IPv4 default gateway from route, ip, or ipconfig text.

    Windows ``ipconfig`` prints an IPv6 gateway on the labeled line and the
    IPv4 gateway on the next indented line. That continuation has no label.
    """
    candidates = []
    pending_labeled = False
    for line in (text or "").splitlines():
        parts = line.split()
        if not parts:
            pending_labeled = False
            continue
        if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            candidates.append(parts[2])
            pending_labeled = False
        elif parts[0] == "default" and "via" in parts:
            index = parts.index("via")
            if index + 1 < len(parts):
                candidates.append(parts[index + 1])
            pending_labeled = False
        elif parts[0] == "default" and len(parts) >= 2:
            candidates.append(parts[1])
            pending_labeled = False
        elif "gateway" in line.lower() and ":" in line:
            value = line.split(":")[-1].strip()
            if value:
                candidates.append(value.split("%", 1)[0])
            pending_labeled = True
        elif pending_labeled and len(parts) == 1 and _ip_or_none(parts[0].split("%", 1)[0]) is not None:
            candidates.append(parts[0].split("%", 1)[0])
        else:
            pending_labeled = False
    for candidate in candidates:
        addr = _ip_or_none(candidate.split("%", 1)[0])
        if isinstance(addr, ipaddress.IPv4Address) and not (
            addr.is_unspecified or addr.is_loopback or addr.is_link_local or addr.is_multicast
        ):
            return str(addr)
    return None


def parse_neighbor_table(text: str) -> dict:
    """Parse Windows ``arp -a`` or Linux ``ip neigh`` text into unique neighbors."""
    ipv4 = {}
    ipv6 = {}
    for line in (text or "").splitlines():
        ip_token = None
        mac = None
        for part in line.split():
            if _MAC_RE.match(part):
                mac = normalize_mac(part)
            elif ip_token is None and _ip_or_none(part) is not None:
                ip_token = part.split("%", 1)[0].strip("[]")
        if not ip_token or not mac or is_junk_mac(mac) or is_discovery_junk(ip_token):
            continue
        addr = _ip_or_none(ip_token)
        if addr is None:
            continue
        bucket = ipv4 if isinstance(addr, ipaddress.IPv4Address) else ipv6
        bucket.setdefault(str(addr), {"ip": str(addr), "mac": mac})
    return {
        "IPv4": [ipv4[key] for key in sorted(ipv4, key=ip_sort_key)],
        "IPv6": [ipv6[key] for key in sorted(ipv6, key=ip_sort_key)],
    }


def format_interface_address(addr) -> str:
    """Return a bare IP string.

    ifaddr reports an IPv6 address as ``(address, flowinfo, scope_id)``.
    """
    if isinstance(addr, (tuple, list)):
        addr = addr[0] if addr else ""
    return str(addr or "").strip().split("%", 1)[0]


def detect_connection_type(iface_name: str) -> str:
    name = (iface_name or "").lower()
    if any(token in name for token in ("wi-fi", "wifi", "wlan", "wireless", "802.11")):
        return "Wi-Fi"
    tokens = [part for part in re.split(r"[^a-z0-9]+", name) if part]
    if any(part.startswith(("wlan", "wlp", "wlx", "wlo")) for part in tokens):
        return "Wi-Fi"
    if any(token in name for token in ("wireguard", "vpn", "ipsec", "tailscale", "zerotier")):
        return "VPN/Tunnel"
    if any(part.startswith(("tun", "tap", "wg", "ppp")) for part in tokens):
        return "VPN/Tunnel"
    if "ethernet" in name or "local area connection" in name:
        return "Wired"
    if any(part.startswith(("eth", "eno", "ens", "enp", "enx", "em")) for part in tokens):
        return "Wired"
    # Some Windows names, such as "Example 2.5GbE Controller", have no "Ethernet" token.
    if any(part == "gbe" or part.endswith("gbe") or part == "gigabit" for part in tokens):
        return "Wired"
    if "bluetooth" in name:
        return "Bluetooth"
    if "loopback" in name or any(
        part == "lo" or (part.startswith("lo") and part[2:].isdigit()) for part in tokens
    ):
        return "Loopback"
    return "Unknown"


def local_ipv4() -> Optional[str]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
        finally:
            sock.close()
        if ip and not str(ip).startswith("127."):
            return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not str(ip).startswith("127."):
            return ip
    except OSError:
        pass
    return None


def format_port(port, banner=None) -> str:
    try:
        number = int(port)
    except (TypeError, ValueError):
        return str(port)
    name = SERVICE_NAMES.get(number)
    label = f"{number}/{name}" if name else str(number)
    if isinstance(banner, str):
        clean = "".join(ch if ch.isprintable() else " " for ch in banner)
        clean = " ".join(clean.split())
        if clean and clean.lower() != "open":
            label += f" ({clean[:60]})"
    return label


def json_safe(value: Any):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [json_safe(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def clamp_number(value, default: float, low: float, high: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))
