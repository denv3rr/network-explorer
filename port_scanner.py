# port_scanner.py
# Concurrent TCP connect scanner and a small UDP service probe.
# Discovery scans this host unless the caller asks for ARP neighbors.

import errno
import logging
import platform
import select
import socket
import sys
import time
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from listeners import collect_listeners, host_is_local, listeners_for_target
from reachability import annotate_listeners, load_firewall_snapshot
from netutil import (
    default_worker_count,
    format_port,
    is_discovery_junk,
    local_ipv4,
    parse_neighbor_table,
    parse_port_spec,
    run_command,
)

try:
    from texttable import Texttable
except Exception:
    Texttable = None

try:
    import colorama

    colorama.init()
except Exception:
    pass


class Colors:
    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.RESET = "\x1b[0m" if enabled else ""
        self.HEADER = "\x1b[38;5;45m" if enabled else ""

C = Colors(enabled=True)


def set_output_color(enabled: bool) -> None:
    """Match progress-bar color to the command's --no-color choice."""
    global C
    C = Colors(enabled=bool(enabled))


def progress_enabled(progress, is_tty: bool) -> bool:
    """Draw a progress line only on a terminal, and never when progress is off."""
    if not is_tty or progress is False:
        return False
    return True

# Top common TCP ports. Kept stable for the default fast scan.
TOP_TCP_PORTS = [
    1, 7, 9, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 135, 137, 138, 139, 143, 161, 162, 389, 443,
    445, 465, 514, 587, 631, 993, 995, 1025, 1433, 1521, 2049, 2375, 2376, 2483, 2484, 3128,
    3306, 3389, 3478, 3690, 4000, 5000, 5060, 5432, 5671, 5672, 5900, 5985, 5986, 6379, 6443,
    7001, 7002, 7071, 7199, 8000, 8008, 8080, 8081, 8088, 8140, 8443, 8888, 9000, 9042, 9092,
    9200, 9300, 9418, 11211, 15672, 27017, 27018, 27019,
]

HTTP_PORTS = {
    80, 81, 88, 443, 444, 591, 593, 8000, 8008, 8080, 8081, 8088, 8443, 8888,
    9000, 9042, 9080, 9443, 10000, 10443,
}

# Payloads for the existing UDP service probe. Unknown ports get a short empty datagram.
UDP_PAYLOADS = {
    53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01",
    123: b"\x1b" + 47 * b"\0",
    137: b"\x80\x92\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20\x43\x4b\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x00\x00\x21\x00\x01",
    161: b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00",
    1900: b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n',
}

DEFAULT_TIMEOUT = 0.30
DEFAULT_WORKERS = default_worker_count()


def get_network_devices(output_queue=None, stop_flag=None):
    """Return neighbor IP addresses from the local ARP or neighbor table."""
    if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
        return {"IPv4": [], "IPv6": []}
    command = ["arp", "-a"] if platform.system() == "Windows" else ["ip", "neigh"]
    parsed = parse_neighbor_table(run_command(command, timeout=10))
    ipv4 = [item["ip"] for item in parsed["IPv4"]]
    ipv6 = [item["ip"] for item in parsed["IPv6"]]
    if output_queue:
        for ip in ipv4:
            output_queue.put(f"  Device found: {ip}")
    return {"IPv4": ipv4, "IPv6": ipv6}


def prepare_target(host: str) -> dict:
    """Resolve one explicit target to an IPv4 address, or explain why it was skipped."""
    host = (host or "").strip().strip("[]")
    if not host:
        return {"error": "Empty host."}
    if "/" in host:
        return {"error": f"CIDR targets are not supported ({host}). Pass explicit hosts."}
    try:
        import ipaddress

        addr = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        addr = None
    if addr is not None:
        if addr.version != 4:
            return {"error": "IPv6 targets are not supported."}
        return {"ip": str(addr), "host": host}
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        return {"error": f"Could not resolve {host}."}
    if not infos:
        return {"error": f"Could not resolve {host}."}
    return {"ip": infos[0][4][0], "host": host}


def _scan_one_tcp(ip: str, port: int, timeout: float):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                return port
    except OSError:
        logging.debug("tcp probe failed for %s:%s", ip, port, exc_info=True)
    return None


# Winsock's select() defaults to 64 sockets. CPython raises that ceiling, and
# Nmap's connect scan stays under FD_SETSIZE for the same reason. One batch
# shares a single timeout, so filtered ports do not each wait alone.
_CONNECT_BATCH = 64
_IN_PROGRESS = {10035, 10036, 10037}
_REFUSED = {10061}
for _name in ("EINPROGRESS", "EWOULDBLOCK", "EALREADY", "EAGAIN", "ECONNREFUSED", "EISCONN"):
    if hasattr(errno, _name):
        if _name == "ECONNREFUSED":
            _REFUSED.add(getattr(errno, _name))
        elif _name == "EISCONN":
            pass
        else:
            _IN_PROGRESS.add(getattr(errno, _name))
_EISCONN = getattr(errno, "EISCONN", 10056)


def connect_tcp_ports(ip, ports, timeout, rate_limit=None, stop_flag=None, on_progress=None, batch_size=None):
    """Non-blocking TCP connect scan.

    Closed and filtered ports in one batch share ``timeout``. The rate limit
    spaces batches. It does not insert a sleep before every port.
    """
    ports = list(ports)
    opened = []
    size = _CONNECT_BATCH if not batch_size else max(1, min(_CONNECT_BATCH, int(batch_size)))
    timeout = max(0.05, float(timeout))
    index = 0
    # Space batch start times. A batch that already ran longer than this
    # interval starts the next one immediately. The first batch does not wait.
    delay = (size / float(rate_limit)) if rate_limit and rate_limit > 0 else 0.0
    next_start = 0.0
    while index < len(ports):
        if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
            break
        if delay and index:
            now = time.monotonic()
            if now < next_start:
                time.sleep(next_start - now)
        started = time.monotonic()
        batch = ports[index : index + size]
        index += len(batch)
        opened.extend(_connect_batch(ip, batch, timeout))
        if delay:
            next_start = started + delay
        if on_progress:
            on_progress(index)
    return opened


def _connect_batch(ip: str, ports: list, timeout: float) -> list:
    pending = {}
    opened = []
    try:
        for port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            try:
                err = sock.connect_ex((ip, int(port)))
            except OSError:
                sock.close()
                continue
            if err in {0, _EISCONN}:
                opened.append(int(port))
                sock.close()
                continue
            if err in _REFUSED:
                sock.close()
                continue
            if err in _IN_PROGRESS:
                pending[sock.fileno()] = (sock, int(port))
                continue
            sock.close()
        deadline = time.monotonic() + timeout
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sockets = [item[0] for item in pending.values()]
            try:
                _readable, writable, exceptional = select.select(sockets, sockets, sockets, min(remaining, 0.2))
            except (OSError, ValueError):
                break
            finished = []
            for sock in list(writable) + list(exceptional):
                try:
                    fd = sock.fileno()
                except OSError:
                    continue
                if fd < 0 or fd not in pending or fd in finished:
                    continue
                finished.append(fd)
                owned, port = pending.pop(fd)
                try:
                    err = owned.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                except OSError:
                    err = 1
                if err == 0:
                    opened.append(port)
                owned.close()
        return opened
    finally:
        for sock, _port in pending.values():
            try:
                sock.close()
            except OSError:
                pass


def _local_tcp_from_table(ip: str, port_list: list) -> Optional[dict]:
    """Use the kernel socket table when the target is this computer."""
    started = time.monotonic()
    try:
        inventory = collect_listeners()
    except Exception:
        logging.debug("socket table read failed", exc_info=True)
        return None
    if inventory.get("status") != "ok":
        return None
    wanted = set(port_list)
    matched = listeners_for_target(inventory.get("listeners") or [], ip, wanted)
    annotate_listeners(matched, load_firewall_snapshot())
    open_ports = {}
    for row in matched:
        port = int(row["port"])
        current = open_ports.get(port)
        label = row.get("process") or (f"pid {row['pid']}" if row.get("pid") is not None else "open")
        if current is None or row.get("exposure") != "local":
            open_ports[port] = label
    return {
        "ip": ip,
        "open_ports": open_ports,
        "listeners": matched,
        "duration": time.monotonic() - started,
        "protocol": "tcp",
        "method": "socket-table",
    }


def _scan_one_udp(ip: str, port: int, timeout: float):
    """Send the existing service payload, or a short datagram when none is defined."""
    payload = UDP_PAYLOADS.get(port, b"\x00" * 8)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(payload, (ip, port))
            data, _ = sock.recvfrom(1024)
            if data:
                return port
    except socket.timeout:
        return None
    except OSError:
        logging.debug("udp probe failed for %s:%s", ip, port, exc_info=True)
    return None


def _progress_bar(done: int, total: int, start_time: float) -> str:
    total = max(total, 1)
    pct = done / total
    width = 26
    filled = int(pct * width)
    mark = f"{C.HEADER}█{C.RESET}" if C.enabled else "█"
    empty = f"{C.HEADER}░{C.RESET}" if C.enabled else "░"
    bar = mark * filled + empty * (width - filled)
    elapsed = max(time.time() - start_time, 0.001)
    rate = done / elapsed
    remaining = (total - done) / rate if rate > 0 else 0
    return f"[{bar}] {pct:6.1%} | {done}/{total} | ETA {remaining:5.1f}s"


def _banner(ip: str, port: int, timeout: float = 0.45, probe: str = "http") -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            if probe == "all":
                payload = b"HEAD / HTTP/1.0\r\n\r\n" if port in HTTP_PORTS else b"\r\n"
                sock.send(payload)
            elif probe == "http" and port in HTTP_PORTS:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(128)
            if not data:
                return "Open"
            text = data.decode(errors="replace")
            text = "".join(ch if ch.isprintable() else " " for ch in text)
            text = " ".join(text.split())
            return (text[:80] or "Open")
    except OSError:
        return "Open"


def _port_list(scan_type: str, protocol: str, start_port: int, end_port: int, port_spec: Optional[str]) -> list[int]:
    if scan_type == "top":
        if protocol == "udp":
            return list(UDP_PAYLOADS.keys())
        return list(TOP_TCP_PORTS)
    if port_spec:
        return parse_port_spec(port_spec)
    if start_port < 1 or end_port > 65535 or start_port > end_port:
        raise ValueError(f"Invalid port range: {start_port}-{end_port}")
    return list(range(start_port, end_port + 1))


def scan_ports(
    ip: str,
    start_port: int,
    end_port: int,
    *,
    output_queue=None,
    stop_flag=None,
    scan_type: str = "top",
    protocol: str = "tcp",
    no_banner: bool = True,
    banner_probe: str = "http",
    rate_limit: Optional[float] = None,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    port_spec: Optional[str] = None,
    progress: Optional[bool] = None,
):
    """Scan one IPv4 host. Returns open ports and, for small UDP scans, silent ports."""
    if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
        return {"ip": ip, "open_ports": {}, "duration": 0.0, "protocol": protocol, "stopped": True}

    prepared = prepare_target(ip)
    if prepared.get("error"):
        return {
            "ip": ip,
            "host": ip,
            "open_ports": {},
            "duration": 0.0,
            "protocol": protocol,
            "error": prepared["error"],
        }
    ip = prepared["ip"]
    port_list = _port_list(scan_type, protocol, start_port, end_port, port_spec)
    total = len(port_list)
    open_ports = {}
    no_response_ports = []
    start_time = time.time()
    workers = max(1, min(256, int(workers)))
    timeout = max(0.05, float(timeout))
    if protocol == "udp":
        timeout = max(1.0, timeout * 3)
    track_no_response = protocol == "udp" and total <= 512
    show_progress = progress_enabled(progress, sys.stdout.isatty())
    drew_progress = False

    def _print_progress(done):
        nonlocal drew_progress
        if not show_progress:
            return
        print("\r" + _progress_bar(done, total, start_time), end="", flush=True)
        drew_progress = True

    if protocol == "tcp" and host_is_local(ip):
        table = _local_tcp_from_table(ip, port_list)
        if table is not None:
            table["host"] = ip
            logging.info("Read %s TCP listeners for %s from the socket table in %.3fs", len(table["open_ports"]), ip, table["duration"])
            return table

    if protocol == "tcp":
        def _on_progress(done_count):
            _print_progress(done_count)

        found = connect_tcp_ports(
            ip,
            port_list,
            timeout,
            rate_limit=rate_limit,
            stop_flag=stop_flag,
            on_progress=_on_progress if show_progress else None,
            batch_size=workers,
        )
        for port in found:
            banner = True
            if not no_banner:
                banner = _banner(ip, port, 0.5, probe=banner_probe)
            open_ports[port] = banner
            if output_queue:
                output_queue.put(f"  [OPEN] {ip}:{format_port(port, banner)}")
        if drew_progress:
            print()
        return {
            "ip": ip,
            "open_ports": open_ports,
            "duration": time.time() - start_time,
            "protocol": protocol,
            "method": "connect",
        }

    interval = 1.0 / float(rate_limit) if rate_limit and rate_limit > 0 else 0.0
    next_submit = time.time()
    scan_func = _scan_one_udp
    done = 0

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {}
        for port in port_list:
            if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
                break
            if interval:
                now = time.time()
                if now < next_submit:
                    time.sleep(next_submit - now)
                next_submit += interval
            futures[executor.submit(scan_func, ip, port, timeout)] = port
        for future in as_completed(futures):
            if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
                break
            port = futures[future]
            try:
                found = future.result()
            except Exception:
                logging.debug("port worker failed for %s:%s", ip, port, exc_info=True)
                found = None
            if found:
                banner = True
                if not no_banner and protocol == "tcp":
                    banner = _banner(ip, found, 0.5, probe=banner_probe)
                open_ports[found] = banner
                if output_queue:
                    output_queue.put(f"  [OPEN] {ip}:{format_port(found, banner)}")
            elif protocol == "udp" and track_no_response:
                no_response_ports.append(port)
            done += 1
            _print_progress(done)

    if drew_progress:
        print()
    result = {
        "ip": ip,
        "open_ports": open_ports,
        "duration": time.time() - start_time,
        "protocol": protocol,
    }
    if protocol == "udp":
        if track_no_response:
            result["udp_no_response"] = sorted(no_response_ports)
        else:
            result["udp_no_response_count"] = total - len(open_ports)
    return result


def _hosts_to_scan(target_hosts, discover_neighbors, output_queue, stop_flag) -> list[str]:
    if target_hosts:
        hosts = []
        for host in target_hosts:
            text = str(host).strip()
            if text and text not in hosts:
                hosts.append(text)
        return hosts
    local = local_ipv4()
    if not discover_neighbors:
        return [local] if local else []
    if output_queue:
        output_queue.put("Identifying network devices...")
    devices = get_network_devices(output_queue, stop_flag)
    hosts = []
    if local:
        hosts.append(local)
    for ip in devices.get("IPv4") or []:
        if ip not in hosts and not is_discovery_junk(ip):
            hosts.append(ip)
    return hosts


def run_port_scan(
    start_port: int = 1,
    end_port: int = 1024,
    *,
    scan_type: str = "top",
    protocol: str = "tcp",
    target_hosts=None,
    no_banner: bool = True,
    banner_probe: str = "http",
    rate_limit: Optional[float] = None,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    output_queue=None,
    stop_flag=None,
    port_spec: Optional[str] = None,
    discover_neighbors: bool = False,
    show_table: bool = False,
    progress: Optional[bool] = None,
):
    """Scan explicit hosts, this computer, or this computer plus ARP neighbors."""
    title = f"=== {protocol.upper()} Port Scan ({scan_type}) ==="
    logging.info(title)
    if output_queue:
        output_queue.put(title)

    hosts = _hosts_to_scan(target_hosts, discover_neighbors, output_queue, stop_flag)
    results = {}
    if not hosts:
        logging.info("No hosts to scan.")
        return results

    for host in hosts:
        if stop_flag and getattr(stop_flag, "is_set", lambda: False)():
            break
        logging.info("Scanning %s...", host)
        if output_queue:
            output_queue.put(f"Scanning {host}...")
        prepared = prepare_target(host)
        if prepared.get("error"):
            results[host] = {
                "ip": host,
                "host": host,
                "open_ports": {},
                "duration": 0.0,
                "protocol": protocol,
                "error": prepared["error"],
            }
            logging.info("Skipping %s: %s", host, prepared["error"])
            continue
        result = scan_ports(
            prepared["ip"],
            start_port,
            end_port,
            output_queue=output_queue,
            stop_flag=stop_flag,
            scan_type=scan_type,
            protocol=protocol,
            no_banner=no_banner,
            banner_probe=banner_probe,
            rate_limit=rate_limit,
            timeout=timeout,
            workers=workers,
            port_spec=port_spec if scan_type != "top" else None,
            progress=progress,
        )
        result["host"] = host
        results[host] = result

    if show_table and Texttable and results:
        table = Texttable(max_width=120)
        table.header(["Host", "Open Ports", "Duration (s)"])
        table.set_deco(Texttable.HEADER | Texttable.BORDER | Texttable.VLINES | Texttable.HLINES)
        for host, result in results.items():
            ports = ", ".join(
                format_port(port, banner) for port, banner in sorted(result.get("open_ports") or {}.items())
            )
            table.add_row([host, ports or "None", f"{result.get('duration', 0):.1f}"])
        print(table.draw())
    return results
