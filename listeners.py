"""Local listening-socket inventory.

A connect scan of this computer is the wrong instrument for an audit. It cannot
see which address a port is bound to, Windows Firewall does not treat a
connection from this host as a remote connection, and a Windows connect to a
closed port can wait through SYN retransmissions (Winsock ``TCP_MAXRT`` /
``SIO_TCP_INITIAL_RTO``). ``netstat -ano`` and ``ss`` read the kernel table,
including the bind address and the process id, in one pass.

``netstat -b`` is avoided on purpose. Resolving every owner by walking modules
is the slow form of this check. Process names come from ``tasklist`` instead.
"""

import csv
import io
import ipaddress
import platform
import re
from typing import Optional

from netutil import format_interface_address, local_ipv4, run_command
from reachability import annotate_listeners, load_firewall_snapshot

_SS_RE = re.compile(
    r"^(?P<proto>tcp|udp)\s+\S+\s+\d+\s+\d+\s+(?P<local>\S+)\s+\S+(?P<rest>.*)$",
    re.I,
)
_SS_PROC_RE = re.compile(r'\(\("(?P<name>[^"]+)",pid=(?P<pid>\d+)', re.I)


def classify_exposure(address: str) -> str:
    """Classify a bind address as local, lan, all, public, or unknown."""
    text = (address or "").strip().strip("[]").split("%", 1)[0]
    if text in {"0.0.0.0", "::", "*"}:
        return "all"
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "local"
    if addr.is_unspecified:
        return "all"
    if addr.is_private or addr.is_link_local:
        return "lan"
    return "public"


def _split_endpoint(token: str):
    token = (token or "").strip()
    if not token or token == "*:*":
        return "", None
    if token.startswith("["):
        host, _, port = token.rpartition(":")
        host = host.strip("[]")
    else:
        host, sep, port = token.rpartition(":")
        if not sep:
            return token, None
    try:
        return host, int(port)
    except ValueError:
        return host, None


def parse_netstat_ano(text: str) -> list:
    """Parse Windows ``netstat -ano`` listening TCP and UDP rows."""
    rows = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() not in {"TCP", "UDP"}:
            continue
        proto = parts[0].lower()
        address, port = _split_endpoint(parts[1])
        if port is None:
            continue
        if proto == "tcp":
            if len(parts) < 5 or parts[3].upper() != "LISTENING":
                continue
            pid_text = parts[4]
        else:
            pid_text = parts[-1]
        try:
            pid = int(pid_text)
        except ValueError:
            pid = None
        rows.append(
            {
                "protocol": proto,
                "address": address,
                "port": port,
                "pid": pid,
                "process": "",
                "exposure": classify_exposure(address),
            }
        )
    return rows


def parse_ss(text: str) -> list:
    """Parse ``ss -lntu`` / ``ss -lntup`` listening rows."""
    rows = []
    for line in (text or "").splitlines():
        match = _SS_RE.match(line.strip())
        if not match:
            continue
        proto = match.group("proto").lower()
        state = line.split(None, 2)[1].upper() if len(line.split()) > 1 else ""
        if proto == "tcp" and state != "LISTEN":
            continue
        address, port = _split_endpoint(match.group("local"))
        if port is None:
            continue
        process = ""
        pid = None
        found = _SS_PROC_RE.search(match.group("rest") or "")
        if found:
            process = found.group("name")
            pid = int(found.group("pid"))
        rows.append(
            {
                "protocol": proto,
                "address": address,
                "port": port,
                "pid": pid,
                "process": process,
                "exposure": classify_exposure(address),
            }
        )
    return rows


def parse_tasklist_csv(text: str) -> dict:
    """Map a PID to an image name from ``tasklist /FO CSV``."""
    mapping = {}
    try:
        reader = csv.reader(io.StringIO(text or ""))
    except csv.Error:
        return mapping
    for row in reader:
        if len(row) < 2:
            continue
        name = row[0].strip().strip('"')
        pid_text = row[1].strip().strip('"').replace(",", "")
        if name.lower() == "image name":
            continue
        try:
            mapping[int(pid_text)] = name
        except ValueError:
            continue
    return mapping


def listener_matches(address: str, target: str) -> bool:
    """Return whether an IPv4 target would hit this bind address.

    IPv6 wildcard sockets are a different family. They stay in the inventory
    and are not treated as an IPv4 listener.
    """
    address = (address or "").strip().strip("[]").lower()
    target = (target or "").strip().lower()
    if address in {"0.0.0.0", "*"}:
        return ":" not in target
    return address == target


def local_ipv4_addresses() -> set:
    """IPv4 addresses that belong to this computer."""
    found = {"127.0.0.1"}
    current = local_ipv4()
    if current:
        found.add(current)
    try:
        import ifaddr

        for adapter in ifaddr.get_adapters():
            for ip in adapter.ips:
                text = format_interface_address(getattr(ip, "ip", ""))
                if text and ":" not in text:
                    found.add(text)
    except Exception:
        pass
    return found


def host_is_local(ip: str) -> bool:
    text = (ip or "").strip()
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    return text in local_ipv4_addresses()


def _attach_processes(rows: list, processes: dict) -> None:
    for row in rows:
        pid = row.get("pid")
        if pid in processes and not row.get("process"):
            row["process"] = processes[pid]


def collect_listeners() -> dict:
    """Read listening TCP and UDP sockets from the local operating system."""
    system = platform.system()
    if system == "Windows":
        text = run_command(["netstat", "-ano"], timeout=20)
        rows = parse_netstat_ano(text)
        processes = parse_tasklist_csv(run_command(["tasklist", "/FO", "CSV", "/NH"], timeout=20))
        _attach_processes(rows, processes)
        status = "ok" if text.strip() else "error"
        return {
            "status": status,
            "method": "netstat -ano",
            "listeners": rows,
            "evidence": text,
            "host": platform.node(),
            "error": "" if status == "ok" else "netstat returned no data",
        }
    if system == "Linux":
        text = run_command(["ss", "-lntup"], timeout=15) or run_command(["ss", "-lntu"], timeout=15)
        rows = parse_ss(text)
        status = "ok" if text.strip() else "error"
        return {
            "status": status,
            "method": "ss -lntup",
            "listeners": rows,
            "evidence": text,
            "host": platform.node(),
            "error": "" if status == "ok" else "ss returned no data",
        }
    text = run_command(["netstat", "-anv", "-p", "tcp"], timeout=15)
    rows = parse_netstat_ano(text)
    status = "ok" if rows else "error"
    return {
        "status": status,
        "method": "netstat -anv",
        "listeners": rows,
        "evidence": text,
        "host": platform.node(),
        "error": "" if status == "ok" else "Could not read the socket table",
    }


def listeners_for_target(listeners: list, target: str, ports: Optional[set] = None) -> list:
    """Keep sockets that an IPv4 connect to ``target`` could reach."""
    matched = []
    for row in listeners or []:
        if row.get("protocol") != "tcp":
            continue
        try:
            port = int(row.get("port"))
        except (TypeError, ValueError):
            continue
        if ports is not None and port not in ports:
            continue
        if listener_matches(str(row.get("address") or ""), target):
            matched.append(row)
    return matched


def run_listener_inventory(output_queue=None, stop_flag=None, **kwargs):
    """Collector entry point used by the audit command."""
    if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
        return {"status": "stopped", "listeners": []}
    try:
        result = collect_listeners()
    except Exception as exc:
        return {"status": "error", "error": str(exc), "listeners": []}
    if result.get("listeners"):
        annotate_listeners(result["listeners"], load_firewall_snapshot())
    count = len(result.get("listeners") or [])
    message = f"Listening sockets: {count} via {result.get('method')}"
    if output_queue:
        output_queue.put(message)
    result["count"] = count
    return result
