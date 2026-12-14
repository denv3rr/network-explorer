# network_explorer.py
# Command line and interactive driver for local network assessment.

import argparse
import json
import logging
import os
import sys
import threading
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import colorama

    colorama.init()
except ImportError:
    pass

from bluetooth_scan import scan_bluetooth
from cases import (
    apply_suppressions,
    cases_for_host,
    diff_findings,
    list_cases,
    load_findings,
    load_suppressions,
    parse_interval,
    preferred_host,
    previous_result,
    resolve_diff_pair,
    write_case,
)
from console import (
    EXPOSURE_PLAIN,
    REACH_PLAIN,
    Palette,
    banner,
    field,
    findings_block,
    match_block,
    plain_label,
    rule,
    select_option,
    stamp,
    table,
)
from doctor import evaluate_doctor, gather_facts
from listeners import run_listener_inventory
from netutil import __version__, format_port, ip_sort_key, json_safe, parse_host_list
from network_scanner import get_network_devices, get_quick_identity, lookup_target_ip, run_network_metadata_scan
from os_security import check_os_security
from outbound_testing import run_outbound_suite
from port_scanner import DEFAULT_WORKERS, run_port_scan, set_output_color
from report import build_findings, decide_exit_code, posture_level, render_markdown
from scan_plan import TOP, resolve_port_scan
from wifi_scan import scan_wifi

PROMPT = "__PROMPT__"


C = Palette(enabled=True)


def print_section(title: str, color=None) -> None:
    print(rule(title, color or C, stamp()))


def setup_logging(silent: bool = False, log_dir: str = None) -> str:
    """Log to logs/NEX_*.log without ANSI codes. Console logging follows --silent."""
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers = [handler for handler in root.handlers if not getattr(handler, "_nex", False)]

    directory = log_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
    os.makedirs(directory, exist_ok=True)
    logfile = os.path.join(directory, datetime.now().strftime("NEX_%Y%m%d_%H%M%S.log"))
    file_handler = logging.FileHandler(logfile, encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"))
    file_handler._nex = True
    root.addHandler(file_handler)

    if not silent:
        console = logging.StreamHandler(sys.stdout)
        console.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"))
        console._nex = True
        root.addHandler(console)

    _prune_logs(directory, keep=logfile)
    return logfile


def _prune_logs(directory: str, keep: str) -> None:
    cutoff = time.time() - 7 * 24 * 3600
    try:
        for name in os.listdir(directory):
            if not (name.startswith("NEX_") and name.endswith(".log")):
                continue
            path = os.path.join(directory, name)
            if os.path.abspath(path) == os.path.abspath(keep):
                continue
            if os.path.isfile(path) and os.path.getmtime(path) < cutoff:
                try:
                    os.remove(path)
                except OSError:
                    pass
    except OSError:
        logging.debug("log prune failed", exc_info=True)


def _table_or_lines(headers: list, rows: list, palette=None) -> None:
    print(table(headers, rows, palette or C))


def _paint(color, level: str, text: str) -> str:
    return f"{_tone(color, level)}{text}{color.RESET}"


def _tone(color, level: str) -> str:
    if level == "ok":
        return color.OK
    if level == "bad":
        return color.BAD
    return color.WARN


def print_summary(results, show_colors: bool) -> None:
    color = Palette(enabled=show_colors)
    by_mod = {}
    for entry in results or []:
        if isinstance(entry, dict) and entry.get("module"):
            by_mod[entry["module"]] = entry.get("result")

    if "wifi" in by_mod:
        print_section("Wi-Fi Summary", color)
        wifi = by_mod["wifi"]
        if isinstance(wifi, dict) and wifi.get("error"):
            print(f"  {color.BAD}Wi-Fi scan failed:{color.RESET} {wifi['error']}")
        elif isinstance(wifi, dict) and wifi.get("networks"):
            rows = []
            for network in wifi["networks"]:
                signal = network.get("signal")
                signal_text = f"{int(signal)}%" if isinstance(signal, (int, float)) else "?"
                channel = network.get("channel")
                rows.append(
                    [
                        network.get("ssid") or "<hidden>",
                        len(network.get("bssids") or []),
                        signal_text,
                        "?" if channel is None else channel,
                        network.get("auth") or "-",
                    ]
                )
            _table_or_lines(["SSID", "BSSIDs", "Signal", "Ch", "Auth"], rows, color)
            print(f"\n  {color.MUTED}Total networks: {len(rows)}{color.RESET}")
            geo = wifi.get("geolocation") if isinstance(wifi.get("geolocation"), dict) else None
            location = geo.get("location") if geo else None
            if isinstance(location, dict):
                lat, lng = location.get("lat"), location.get("lng")
                if isinstance(lat, (int, float)) and isinstance(lng, (int, float)):
                    method = "Wi-Fi" if geo.get("method") == "wifi" else "IP fallback"
                    accuracy = geo.get("accuracy_m")
                    extra = f" (±{int(accuracy)} m)" if isinstance(accuracy, (int, float)) else ""
                    print(f"  {color.MUTED}Approximate area ({method}):{color.RESET} {lat:.4f}, {lng:.4f}{extra}")
        else:
            note = "No networks found."
            if isinstance(wifi, dict):
                note = wifi.get("reason") or wifi.get("note") or note
            print(f"  {color.WARN}No Wi-Fi data.{color.RESET}")
            print(f"  {color.MUTED}Reason: {note}{color.RESET}")

    if "network" in by_mod:
        print_section("Host / Network", color)
        network = by_mod["network"]
        if isinstance(network, dict) and network.get("error") and "hostname" not in network:
            print(f"  {color.BAD}Network metadata failed:{color.RESET} {network['error']}")
        elif isinstance(network, dict):
            _table_or_lines(
                ["Hostname", "Local IP", "Connection", "OS"],
                [[
                    network.get("hostname") or "?",
                    network.get("local_ip") or "?",
                    network.get("connection_type") or "?",
                    network.get("os") or "?",
                ]],
                color,
            )
            groups = network.get("interface_groups")
            if not groups and network.get("interfaces"):
                from network_scanner import group_interfaces

                groups = group_interfaces(network["interfaces"])
            if groups:
                rows = []
                for group in groups:
                    addresses = ", ".join(
                        item.get("address") or "?"
                        for item in (group.get("addresses") or [])
                    )
                    rows.append([group.get("name") or "?", addresses, group.get("type") or "?"])
                print(f"\n  {color.HEADER}Interfaces:{color.RESET}")
                _table_or_lines(["Interface", "Addresses", "Type"], rows, color)
            if network.get("gateway"):
                print(f"\n  {color.MUTED}Default gateway:{color.RESET} {network['gateway']}")
            public = network.get("public") if isinstance(network.get("public"), dict) else None
            if public:
                line = f"  {color.MUTED}Public IP:{color.RESET} {public.get('ip') or '?'}"
                if public.get("isp"):
                    line += f" | ISP: {public['isp']}"
                if public.get("asn"):
                    line += f" ({public['asn']})"
                print(line)
                place = ", ".join(part for part in (public.get("city"), public.get("region"), public.get("country")) if part)
                if place:
                    print(f"  {color.MUTED}Location:{color.RESET} {place}")
                lat, lon = public.get("lat"), public.get("lon")
                if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                    print(f"  {color.MUTED}Coordinates:{color.RESET} {lat:.4f}, {lon:.4f}")
        else:
            print(f"  {network}")

    if "ports" in by_mod:
        print_section("Port Scan Results", color)
        ports = by_mod["ports"]
        if not isinstance(ports, dict) or not ports:
            print(f"  {color.WARN}No hosts to scan.{color.RESET}")
            print(f"  {color.MUTED}The default target is this computer. Pass --host or --discover.{color.RESET}")
        elif ports.get("error") and not any(isinstance(value, dict) and "open_ports" in value for value in ports.values()):
            print(f"  {color.BAD}Port scan failed:{color.RESET} {ports['error']}")
        else:
            rows = []
            for host in sorted(ports, key=ip_sort_key):
                info = ports[host]
                if not isinstance(info, dict):
                    continue
                if info.get("error") and not info.get("open_ports"):
                    rows.append([host, info["error"], "-"])
                    continue
                open_ports = info.get("open_ports") or {}
                rendered = [format_port(port, banner) for port, banner in sorted(open_ports.items(), key=lambda item: int(item[0]))]
                ports_text = ", ".join(rendered) if rendered else "None"
                if len(rendered) > 12:
                    ports_text = ", ".join(rendered[:12]) + f" (+{len(rendered) - 12})"
                if info.get("protocol") == "udp":
                    silent = info.get("udp_no_response")
                    if isinstance(silent, list):
                        extra = ", ".join(map(str, silent[:8]))
                        if len(silent) > 8:
                            extra += f" (+{len(silent) - 8})"
                        ports_text = f"open: {ports_text} | no response: {extra or 'none'}"
                    elif isinstance(info.get("udp_no_response_count"), int):
                        ports_text = f"open: {ports_text} | no response: {info['udp_no_response_count']}"
                rows.append([host, ports_text, f"{float(info.get('duration') or 0):.1f}s"])
            _table_or_lines(["Host", "Open Ports", "Duration"], rows, color)
            if any(isinstance(info, dict) and info.get("method") == "socket-table" for info in ports.values()):
                print(f"\n  {color.MUTED}These ports were read from this computer. Nothing was contacted.{color.RESET}")

    if "listeners" in by_mod:
        print_section("Programs accepting connections", color)
        inventory = by_mod["listeners"]
        rows = []
        if isinstance(inventory, dict):
            for row in inventory.get("listeners") or []:
                if not isinstance(row, dict):
                    continue
                reach = row.get("reachability") if isinstance(row.get("reachability"), dict) else {}
                rows.append(
                    [
                        f"{row.get('protocol', 'tcp')}/{row.get('port')}",
                        row.get("address") or "?",
                        row.get("process") or (f"pid {row.get('pid')}" if row.get("pid") is not None else "?"),
                        plain_label(EXPOSURE_PLAIN, row.get("exposure"), "?"),
                        plain_label(REACH_PLAIN, reach.get("state"), "—"),
                    ]
                )
        if rows:
            _table_or_lines(["Socket", "Address", "Program", "Who can connect", "Firewall"], rows, color)
            method = inventory.get("method") if isinstance(inventory, dict) else ""
            print(
                f"\n  {color.MUTED}{len(rows)} programs"
                + (f" via {method}" if method else "")
                + ". A program waiting here is not proof another computer can connect."
                + f"{color.RESET}"
            )
        else:
            note = "No programs are waiting for connections."
            if isinstance(inventory, dict) and inventory.get("error"):
                note = str(inventory["error"])
            print(f"  {color.WARN}{note}{color.RESET}")

    if "os" in by_mod:
        print_section("Firewall and antivirus", color)
        payload = by_mod["os"]
        data = payload.get("data") if isinstance(payload, dict) else None
        if isinstance(payload, dict) and payload.get("error") and not data:
            print(f"  {color.BAD}OS check failed:{color.RESET} {payload['error']}")
        elif isinstance(data, dict) and data:
            firewall = str(data.get("firewall") or "unknown")
            print(field("FIREWALL", firewall.upper(), color, _tone(color, posture_level(firewall))))
            if posture_level(firewall) == "bad":
                print(f"  {color.MUTED}The firewall is off. Turn it on for the network you are using.{color.RESET}")
            if "antivirus" in data:
                antivirus = str(data.get("antivirus") or "unknown")
                print(field("ANTIVIRUS", antivirus.upper(), color, _tone(color, posture_level(antivirus))))
            realtime = data.get("defender_realtime")
            if realtime in {"on", "off"}:
                level = "ok" if realtime == "on" else "bad"
                label = "ON" if realtime == "on" else "OFF"
                print(field("REALTIME", label, color, _tone(color, level)))
            if data.get("details"):
                print("\n  Details:")
                for detail in data["details"]:
                    print(f"   - {detail}")
        else:
            print(f"  {payload}")

    if "bluetooth" in by_mod:
        print_section("Bluetooth devices nearby", color)
        bluetooth = by_mod["bluetooth"]
        if isinstance(bluetooth, dict) and bluetooth.get("error"):
            print(f"  {color.WARN}Bluetooth unavailable:{color.RESET} {bluetooth.get('note') or bluetooth['error']}")
        elif isinstance(bluetooth, dict) and bluetooth.get("devices"):
            rows = [[item.get("name") or "Unknown", item.get("address") or "?", item.get("rssi")] for item in bluetooth["devices"]]
            _table_or_lines(["Name", "Address", "Signal"], rows, color)
            print(f"\n  {color.MUTED}A number closer to zero means a stronger signal.{color.RESET}")
        else:
            print(f"  {color.MUTED}No Bluetooth devices found.{color.RESET}")


def print_findings(findings, color=None) -> None:
    palette = color or C
    print(rule("Findings", palette, stamp()))
    print(findings_block(findings, palette))


def print_match(changes: dict, *, label: str = "") -> None:
    print(rule("Match", C, stamp()))
    added = changes.get("added") or []
    changed = changes.get("changed") or []
    resolved = changes.get("resolved") or []
    unchanged = changes.get("unchanged") or []
    unchanged_count = unchanged if isinstance(unchanged, int) else len(unchanged)
    print(
        f"  Added: {len(added)}  Changed: {len(changed)}  "
        f"Resolved: {len(resolved)}  Unchanged: {unchanged_count}"
    )
    print(match_block(changes, C, label=label))


def print_pentest_results(results: dict, show_section: bool = True):
    if show_section:
        print_section("Inspector Results")
    if "web" in results:
        web = results["web"]
        if "error" in web and "target" not in web:
            print(f"  {C.BAD}Web error:{C.RESET} {web['error']}")
        else:
            _field("TARGET", web.get("target"))
            if web.get("status_code"):
                _field("STATUS", web.get("status_code"))
            _field("SERVER", web.get("server"))
            if web.get("scheme_note"):
                print(f"  {C.MUTED}{web['scheme_note']}{C.RESET}")
            missing = web.get("missing_security") or []
            if missing:
                print(f"  {C.WARN}Missing security headers:{C.RESET}")
                for header in missing:
                    print(f"   - {header}")
            else:
                print(f"  {C.OK}Basic security headers present.{C.RESET}")
            for issue in web.get("cookie_issues") or []:
                print(f"  {C.WARN}Cookie:{C.RESET} {issue}")
    if "ssl" in results:
        ssl_info = results["ssl"]
        if ssl_info.get("error") and "expiry" not in ssl_info:
            print(f"\n  {C.WARN}SSL/TLS:{C.RESET} {ssl_info['error']}")
        else:
            print(f"\n  {C.HEADER}CERTIFICATE{C.RESET}")
            _field("ISSUER", ssl_info.get("issuer"))
            _field("EXPIRES", ssl_info.get("expiry"))
            days = ssl_info.get("days_remaining")
            if isinstance(days, int):
                level = "bad" if days < 0 else "warn" if days <= 30 else "ok"
                print(f"   Days remaining: {_paint(C, level, str(days))}")
            print(f"   Valid: {ssl_info.get('valid')}")
    if results.get("paths"):
        print(f"\n  {C.HIGHLIGHT}Published paths:{C.RESET}")
        for path in results["paths"]:
            print(f"   {path.get('status')}: {path.get('url')}")
    if results.get("admin"):
        print(f"\n  {C.BAD}Active probes: admin paths{C.RESET}")
        for path in results["admin"]:
            print(f"   {path.get('status')}: {path.get('url')}")
    if results.get("methods"):
        methods = results["methods"]
        if "error" in methods:
            print(f"\n  {C.BAD}Active probes: HTTP methods{C.RESET} {methods['error']}")
        else:
            print(f"\n  {C.BAD}Active probes: HTTP methods{C.RESET} {methods.get('allow') or 'Unknown'}")
    if results.get("active_paths"):
        print(f"\n  {C.BAD}Active probes: extra paths{C.RESET}")
        for path in results["active_paths"]:
            print(f"   {path.get('status')}: {path.get('url')}")
    if results.get("osint"):
        print(f"\n  {C.HIGHLIGHT}External OSINT:{C.RESET}")
        osint = results["osint"]
        rdap_domain = osint.get("rdap_domain") or {}
        if rdap_domain.get("ldhName") or rdap_domain.get("handle"):
            print(f"   RDAP domain: {rdap_domain.get('ldhName') or rdap_domain.get('handle')}")
        rdap_ip = osint.get("rdap_ip") or {}
        if rdap_ip.get("handle"):
            print(f"   RDAP IP: {rdap_ip.get('handle')}")
        geo = osint.get("ip_geo") or {}
        place = ", ".join(part for part in (geo.get("city"), geo.get("region"), geo.get("country_name")) if part)
        if place:
            print(f"   Geo: {place}")
        if geo.get("org"):
            print(f"   Org: {geo.get('org')}")
    if "dns" in results:
        print(f"\n  {C.HIGHLIGHT}DNS records:{C.RESET}")
        for key, value in results["dns"].items():
            print(f"   {key}: {value}")


def _field(label: str, value, paint=None) -> None:
    print(field(label, value, C, paint or ""))


def print_lookup_results(data: dict):
    print_section("Lookup")
    if not isinstance(data, dict):
        print(f"  {data}")
        return
    if data.get("scope") == "non-public":
        _field("TARGET", data.get("target"))
        _field("ADDRESS", data.get("resolved_ip"), C.OK)
        print(f"  {C.MUTED}{data.get('note')}{C.RESET}")
        return
    if data.get("error") and not data.get("city"):
        _field("ERROR", data["error"], C.BAD)
        if data.get("resolved_ip"):
            _field("ADDRESS", data.get("resolved_ip"))
        return
    _field("TARGET", data.get("target"))
    _field("ADDRESS", data.get("resolved_ip"), C.OK)
    _field("ORG", f"{data.get('isp')}  /  {data.get('org')}")
    _field("AREA", f"{data.get('city')}, {data.get('country')}")
    lat, lon = data.get("lat"), data.get("lon")
    if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
        _field("COORDS", f"{lat:.4f}, {lon:.4f}")
    _field("ZONE", data.get("timezone"))
    _field("ASN", data.get("as"))


def print_outbound_results(results: dict):
    print_section("Outbound Testing Results")
    meta = results.get("_meta") or {}
    if meta:
        mode = "ACTIVE" if meta.get("active") else "SAFE"
        external = "external lookups on" if meta.get("external") else "no external lookups"
        rate = meta.get("rate_limit")
        _field("MODE", f"{mode}   {external}   {rate}/s", C.WARN)
        if meta.get("rate_note"):
            print(f"  {C.MUTED}{meta['rate_note']}{C.RESET}")
    print_pentest_results(results.get("webdns") or {}, show_section=False)


_AUDIT_LIMITATIONS = [
    "Listening sockets come from the operating system table. A connect scan was not used to judge this host.",
    "A listening socket does not prove that another computer can connect. The host firewall can still drop that traffic.",
    "Baseline values are what the local tools reported. Unknown means the tool could not read that setting.",
    "Sign-in checks read account flags and SSH settings. They do not read passwords, hashes, or saved sign-in secrets.",
    "Firewall reachability is an inbound-rule reading. It is not a completed connection from another computer.",
]


def _payload(modules=None, outbound=None, lookup=None, doctor=None, mode: str = "scan") -> dict:
    modules = modules or []
    payload = {
        "tool": "network-explorer",
        "version": __version__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modules": modules,
        "outbound": outbound,
        "lookup": lookup,
        "doctor": doctor,
        "findings": build_findings(modules, outbound=outbound),
    }
    if mode == "audit":
        payload["scope"] = {"mode": "audit", "limitations": list(_AUDIT_LIMITATIONS)}
    return payload


def _write_outputs(args, payload: dict) -> bool:
    failed = False
    if getattr(args, "json_out", None):
        try:
            with open(args.json_out, "w", encoding="utf-8") as handle:
                json.dump(json_safe(payload), handle, indent=2)
                handle.write("\n")
            logging.info("Saved JSON results to %s", args.json_out)
        except OSError as exc:
            logging.error("Failed writing JSON: %s", exc)
            failed = True
    if getattr(args, "report", None):
        try:
            with open(args.report, "w", encoding="utf-8") as handle:
                handle.write(render_markdown(json_safe(payload)))
            logging.info("Saved report to %s", args.report)
        except OSError as exc:
            logging.error("Failed writing report: %s", exc)
            failed = True
    return failed


def _apply_suppressions(args, payload: dict):
    path = getattr(args, "suppress", None)
    if not path and os.path.exists("nex-suppress.json"):
        path = "nex-suppress.json"
    if not path:
        return None
    try:
        rules = load_suppressions(path)
    except (OSError, ValueError) as exc:
        print(f"  {C.BAD}Could not read suppressions: {exc}{C.RESET}")
        return 2
    apply_suppressions(payload.get("findings") or [], rules)
    return None


def _finish(args, payload: dict, logfile: str, *, show_findings: bool = True, audit=None) -> int:
    is_audit = bool(getattr(args, "audit", False)) if audit is None else bool(audit)
    if is_audit:
        payload["scope"] = {"mode": "audit", "limitations": list(_AUDIT_LIMITATIONS)}
    suppressed = _apply_suppressions(args, payload)
    if suppressed:
        return suppressed
    if show_findings:
        print_findings(payload.get("findings") or [])
    failed = _write_outputs(args, payload)
    if is_audit or getattr(args, "case_dir", None):
        root = getattr(args, "case_dir", None) or os.path.join(os.getcwd(), "cases")
        try:
            case_path = write_case(payload, root)
            if not args.silent:
                print(f"\n  {C.MUTED}Case: {case_path}{C.RESET}")
        except OSError as exc:
            logging.error("Failed writing case: %s", exc)
            failed = True
        else:
            if is_audit and not args.silent:
                _print_case_match(root, case_path)
    if logfile and not args.silent:
        print(f"\n  {C.MUTED}Log: {logfile}{C.RESET}")
    module_failed = any(item.get("status") == "error" for item in payload.get("modules") or [])
    return decide_exit_code(
        strict=bool(args.strict),
        findings=payload.get("findings") or [],
        write_failed=failed,
        module_failed=module_failed,
    )


def module_status(result) -> str:
    """Map a module result onto ok, unavailable, stopped, or error."""
    if not isinstance(result, dict):
        return "ok"
    declared = result.get("status")
    if declared in {"ok", "ok_empty"}:
        return "ok"
    if declared in {"unavailable", "no_adapter", "unsupported"}:
        return "unavailable"
    if declared == "stopped":
        return "stopped"
    if declared == "error":
        return "error"
    if result.get("error") and not any(key in result for key in ("hostname", "open_ports", "data")):
        return "error"
    return "ok"


class Scanner:
    def __init__(self, stop_flag=None):
        self.stop_flag = stop_flag or threading.Event()
        self.results = []

    def _run_port_scan(self, options: dict):
        spec = options.get("port_spec")
        start, end = 1, 1024
        if isinstance(spec, str) and spec.count("-") == 1:
            left, right = spec.split("-", 1)
            if left.isdigit() and right.isdigit():
                start, end = int(left), int(right)
        return run_port_scan(
            start_port=start,
            end_port=end,
            scan_type=options.get("scan_type", "top"),
            protocol=options.get("protocol", "tcp"),
            target_hosts=options.get("hosts"),
            no_banner=options.get("no_banner", True),
            banner_probe=options.get("banner_probe", "http"),
            rate_limit=options.get("rate_limit"),
            timeout=options.get("timeout", 0.30),
            workers=options.get("workers", DEFAULT_WORKERS),
            stop_flag=self.stop_flag,
            output_queue=options.get("output_queue"),
            port_spec=spec,
            discover_neighbors=bool(options.get("discover_neighbors")),
            show_table=False,
            progress=options.get("progress", True),
        )

    def run_scan(self, selected_modules=None, **scan_options):
        selected_modules = list(selected_modules or [])
        allow_external = bool(scan_options.get("allow_external", False))
        on_module = scan_options.get("on_module")
        common = {"stop_flag": self.stop_flag, "output_queue": scan_options.get("output_queue")}
        total = len(selected_modules)
        for index, module in enumerate(selected_modules, 1):
            if not scan_options.get("silent"):
                print(f"  {C.MUTED}Step [{index}/{total}]: Running {module}...{C.RESET}")
            started = time.time()
            try:
                if module == "wifi":
                    result = scan_wifi(
                        wifi_interface=scan_options.get("wifi_interface"),
                        do_geolocation=bool(scan_options.get("geo")),
                        allow_external=allow_external,
                        diag=bool(scan_options.get("diag")),
                        **common,
                    )
                elif module == "ports":
                    result = self._run_port_scan(scan_options)
                elif module == "network":
                    result = run_network_metadata_scan(allow_external=allow_external, **common)
                elif module == "bluetooth":
                    result = scan_bluetooth(duration=scan_options.get("bt_seconds"), **common)
                elif module == "listeners":
                    result = run_listener_inventory(**common)
                elif module == "os":
                    result = check_os_security(**common)
                else:
                    raise ValueError(f"Unknown module: {module}")
                status = module_status(result)
                record = {
                    "module": module,
                    "status": status,
                    "duration": round(time.time() - started, 3),
                    "result": result,
                }
                if status == "error" and isinstance(result, dict) and result.get("error"):
                    record["error"] = str(result["error"])
                self.results.append(record)
                if on_module:
                    on_module(record, list(self.results))
            except Exception as exc:
                logging.error("Error in %s: %s", module, exc)
                self.results.append(
                    {
                        "module": module,
                        "status": "error",
                        "duration": round(time.time() - started, 3),
                        "error": str(exc),
                        "result": {"error": str(exc)},
                    }
                )
                if on_module:
                    on_module(self.results[-1], list(self.results))

    def get_results(self):
        return self.results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nex",
        description="Local-first network and host assessment.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  nex audit --yes\n"
            "  nex cases\n"
            "  nex diff\n"
            "  nex watch --interval 15m --yes\n"
            "  nex ui\n"
            "  nex --doctor\n"
            "  nex --ports 22,80,443 --host 127.0.0.1\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"network-explorer {__version__}")
    parser.add_argument("--wifi", action="store_true", help="Scan visible Wi-Fi networks")
    parser.add_argument("--bluetooth", action="store_true", help="Scan nearby Bluetooth Low Energy devices")
    parser.add_argument("--os", dest="os_check", action="store_true", help="Check the local firewall and antivirus")
    parser.add_argument("--network", action="store_true", help="Show local interfaces, gateway, and optional public IP")
    parser.add_argument("--ports", nargs="?", const=TOP, default=None, help="Top TCP ports, or a list such as 22,80,443 or 1-1024. This host is read from the OS socket table")
    parser.add_argument("--listeners", action="store_true", help="List local listening sockets, bind addresses, and processes")
    parser.add_argument("--audit", action="store_true", help="Run the local audit, write a case, and match it to the previous case")
    parser.add_argument("--watch", action="store_true", help="Repeat the local audit and print each change from the previous case")
    parser.add_argument("--interval", default=None, help="Watch cadence, such as 30s, 15m, or 1h. Default: 15m")
    parser.add_argument("--watch-cycles", type=int, default=None, help="Stop watch after this many audits")
    parser.add_argument("--ui", action="store_true", help="Open the local case console in a browser")
    parser.add_argument("--ui-port", type=int, default=8765, help="Loopback port for the console. Default: 8765")
    parser.add_argument("--no-browser", action="store_true", help="Serve the console without opening a browser")
    parser.add_argument("--host", "--hosts", dest="hosts", help="Comma-separated hosts. Default: this computer")
    parser.add_argument("--discover", action="store_true", help="Also port-scan neighbors from the local ARP table")
    parser.add_argument("--fast", action="store_true", help="Top TCP ports, no banners, short timeout")
    parser.add_argument("--no-banner", action="store_true", help="Skip banner reads on open TCP ports")
    parser.add_argument("--timeout", type=float, default=None, help="Per-port timeout in seconds")
    parser.add_argument("--workers", type=int, default=None, help="UDP workers, or TCP connect batch size up to 64")
    parser.add_argument("--rate", type=float, default=None, help="Port probes per second per host. 0 means no limit")
    parser.add_argument("--profile", choices=["safe", "normal", "aggressive"], default="safe", help="Scan intensity. Default: safe")
    parser.add_argument("--protocol", choices=["tcp", "udp"], default=None, help="Port scan protocol. Default: tcp")
    parser.add_argument("--geo", action="store_true", help="Approximate Wi-Fi area. Requires --external and an API key")
    parser.add_argument("--wifi_interface", help="Wi-Fi interface name")
    parser.add_argument("--wifi-diag", action="store_true", help="Print raw Wi-Fi command output")
    parser.add_argument("--json", dest="json_out", help="Write a versioned JSON report")
    parser.add_argument("--report", help="Write a Markdown report")
    parser.add_argument("--all", action="store_true", help="Run Wi-Fi, Bluetooth, OS, network metadata, listening sockets, and a local port scan")
    parser.add_argument("--silent", action="store_true", help="Skip the banner, prompts, and progress output")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--external", action="store_true", help="Allow public IP, vendor, and geolocation lookups")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompts")
    parser.add_argument("--strict", action="store_true", help="Exit 1 when an unsuppressed high finding is present")
    parser.add_argument("--case-dir", default=None, help="Directory for audit cases. Default for --audit: ./cases")
    parser.add_argument("--suppress", default=None, help="JSON file of finding suppressions. Defaults to nex-suppress.json when that file exists")
    parser.add_argument("--doctor", action="store_true", help="Check Python, dependencies, and local Wi-Fi prerequisites")
    parser.add_argument("--log-dir", default=None, help="Directory for NEX log files")
    parser.add_argument("--bt-seconds", type=float, default=5, help="Bluetooth scan length, from 1 to 30 seconds")
    parser.add_argument("--lookup", nargs="?", const=PROMPT, help="Look up an IP or domain. Public lookups need --external")
    parser.add_argument("--outbound", nargs="?", const=PROMPT, help="Low-rate header, certificate, and DNS check")
    parser.add_argument("--outbound-active", action="store_true", help="Enable active outbound probing")
    parser.add_argument("--outbound-aggressive", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--outbound-rate", type=float, default=None, help="Outbound requests per second, capped at 5")
    parser.add_argument("--active-ok", action="store_true", help="Confirm you have permission for active probing")
    parser.add_argument("--aggressive-ok", action="store_true", help=argparse.SUPPRESS)
    return parser


def _choice(number: str, label: str, note: str = "") -> None:
    extra = f"   {C.MUTED}{note}{C.RESET}" if note else ""
    print(f"  {C.HIGHLIGHT}{number:>2}{C.RESET}   {label}{extra}")


def choose_port_scan_type() -> str:
    print(rule("Port scan", C))
    _choice("1", "Top TCP ports", "fast")
    _choice("2", "TCP range 1-1024")
    _choice("3", "Common UDP services")
    try:
        choice = input(f"\n  {C.OK}▸{C.RESET}  ").strip()
    except EOFError:
        return "1"
    return choice if choice in {"1", "2", "3"} else "1"


def choose_discover() -> bool:
    print(rule("Targets", C))
    _choice("1", "This computer only")
    _choice("2", "This computer and devices already seen")
    try:
        choice = input(f"\n  {C.OK}▸{C.RESET}  ").strip()
    except EOFError:
        return False
    return choice == "2"


def main_menu():
    while True:
        print(rule("Select", C))
        print(f"  {C.MUTED}SCAN{C.RESET}")
        _choice("1", "Full checkup", "Wi-Fi, Bluetooth, firewall, addresses, ports")
        _choice("2", "Wi-Fi networks nearby")
        _choice("3", "Which ports answer")
        _choice("4", "Devices already seen", "no extra probing")
        _choice("5", "Check a website", "certificate, name lookup, page labels")
        _choice("6", "Look up an address")
        _choice("7", "This computer's addresses")
        _choice("8", "Firewall and antivirus")
        _choice("9", "Bluetooth devices nearby")
        print(f"\n  {C.MUTED}CASE{C.RESET}")
        _choice("10", "Save a checkup", "compare it with the last one")
        _choice("11", "Programs accepting connections")
        _choice("12", "What changed since last time")
        print(f"\n  {C.MUTED}LEAVE{C.RESET}")
        _choice("0", "Exit")
        choice = input(f"\n  {C.OK}▸{C.RESET}  ").strip()
        if choice == "1":
            return (["wifi", "bluetooth", "os", "network", "ports"], True, None)
        if choice == "2":
            return (["wifi"], True, None)
        if choice == "3":
            return (["ports"], False, None)
        if choice == "4":
            return ([], True, "lan_discovery")
        if choice == "5":
            return ([], True, "outbound")
        if choice == "6":
            return ([], True, "lookup")
        if choice == "7":
            return (["network"], True, None)
        if choice == "8":
            return (["os"], True, None)
        if choice == "9":
            return (["bluetooth"], True, None)
        if choice == "10":
            return (["os", "network", "listeners"], True, "audit")
        if choice == "11":
            return (["listeners"], True, None)
        if choice == "12":
            return ([], True, "compare")
        if choice == "0":
            return ([], True, "exit")
        print(f"  {C.WARN}Choose a number from the menu.{C.RESET}\n")


def _print_banner() -> None:
    print(banner(__version__, C))


def _print_identity(allow_external: bool) -> None:
    try:
        ident = get_quick_identity(allow_external=allow_external)
    except Exception:
        logging.debug("identity failed", exc_info=True)
        return
    host = ident.get("hostname") or "?"
    ip = ident.get("local_ip") or "?"
    conn = ident.get("connection_type") or "Unknown"
    public = ident.get("public") or {}
    conn_color = C.OK if conn in {"Wired", "Wi-Fi"} else C.WARN
    _field("HOST", host, C.OK)
    _field("ADDR", f"{ip}   {conn}", conn_color)
    if public.get("city"):
        _field("AREA", f"{public.get('city')}, {public.get('country')}")
    if not allow_external:
        _field("WAN", "off until --external", C.MUTED)
    elif public.get("ip"):
        _field("WAN", public.get("ip"), C.OK)
    else:
        _field("WAN", "unavailable", C.BAD)
    print()


def _confirm_action(action_label: str, *, allow_external: bool, assume_yes: bool, silent: bool) -> bool:
    if assume_yes or silent:
        return True
    if not sys.stdin.isatty():
        print(f"\n  {C.WARN}Refusing to run {action_label} without confirmation. Pass --yes.{C.RESET}")
        return False
    message = f"This will run: {action_label}."
    if allow_external:
        message += " External lookups may send addresses to third-party services."
    print(f"\n  {C.WARN}{message}{C.RESET}")
    try:
        answer = input(f"  {C.OK}Proceed? (y/N):{C.RESET} ").strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


def _confirm_active(action_label: str) -> bool:
    print(f"\n  {C.BAD}Active probing enabled for {action_label}.{C.RESET}")
    print(f"  {C.BAD}Only continue when you have explicit permission to test the target.{C.RESET}")
    try:
        answer = input(f"  {C.OK}Type AGREE to continue:{C.RESET} ").strip()
    except EOFError:
        return False
    return answer == "AGREE"


def _prompt_target(value: str, label: str):
    if value != PROMPT:
        text = (value or "").strip()
        return text or None
    if not sys.stdin.isatty():
        print(f"  {C.WARN}No {label} provided.{C.RESET}")
        return None
    try:
        text = input(f"  {C.OK}Enter {label}:{C.RESET} ").strip()
    except EOFError:
        return None
    return text or None


def _case_root(args) -> str:
    return getattr(args, "case_dir", None) or os.path.join(os.getcwd(), "cases")


def _baseline_findings(args):
    """Findings from the newest case for this computer, if one exists."""
    root = _case_root(args)
    host = preferred_host(root)
    rows = cases_for_host(root, host)
    if not rows:
        return None
    try:
        return load_findings(rows[-1]["result"])
    except (OSError, ValueError):
        return None


def _print_case_match(root: str, case_directory: str) -> None:
    result = os.path.join(case_directory, "result.json")
    try:
        older = previous_result(root, result)
    except OSError:
        older = None
    if not older:
        print(f"\n  {C.MUTED}No earlier case for this host. The next audit will match against this one.{C.RESET}")
        return
    try:
        changes = diff_findings(load_findings(older), load_findings(result))
    except (OSError, ValueError) as exc:
        print(f"\n  {C.WARN}Could not match the previous case: {exc}{C.RESET}")
        return
    print_match(changes, label=os.path.basename(os.path.dirname(older)))


def _live_match(previous, record, results) -> None:
    if not previous:
        return
    changes = diff_findings(previous, build_findings(results))
    name = str(record.get("module") or "module")
    print(
        f"  {C.MUTED}match{C.RESET}  {name:<12}"
        f"  {C.ADDED}+{len(changes['added'])}{C.RESET}"
        f"  {C.CHANGED}~{len(changes['changed'])}{C.RESET}"
        f"  {C.MUTED}-{len(changes['resolved'])}{C.RESET}"
    )


def _run_modules(selected, args, *, auto_mode: bool, interactive: bool, menu_choice=None, discover_override=None, previous_findings=None):
    hosts = parse_host_list(args.hosts)
    plan = {}
    if "ports" in selected:
        plan = resolve_port_scan(args, auto_mode=auto_mode, interactive=interactive, menu_choice=menu_choice)
        if discover_override is not None:
            plan["discover_neighbors"] = discover_override
        logging.info(
            "Port plan: type=%s protocol=%s ports=%s discover=%s",
            plan.get("scan_type"),
            plan.get("protocol"),
            plan.get("port_spec") or "top",
            plan.get("discover_neighbors"),
        )
    if args.geo and not args.external and not args.silent:
        print(f"  {C.WARN}Wi-Fi geolocation needs --external.{C.RESET}")
    options = {
        "allow_external": bool(args.external),
        "silent": bool(args.silent),
        "wifi_interface": args.wifi_interface,
        "geo": bool(args.geo and args.external),
        "diag": bool(args.wifi_diag),
        "hosts": hosts or None,
        "bt_seconds": args.bt_seconds,
    }
    options.update(plan)
    if previous_findings and not args.silent:
        options["on_module"] = lambda record, results: _live_match(previous_findings, record, results)
    scanner = Scanner()
    scanner.run_scan(selected, **options)
    return scanner.get_results()


def _selected_modules(args) -> list:
    if args.audit:
        selected = ["os", "network", "listeners"]
    elif args.all:
        selected = ["wifi", "bluetooth", "os", "network", "listeners", "ports"]
    else:
        selected = []
    if args.wifi and "wifi" not in selected:
        selected.append("wifi")
    if args.bluetooth and "bluetooth" not in selected:
        selected.append("bluetooth")
    if args.os_check and "os" not in selected:
        selected.append("os")
    if args.network and "network" not in selected:
        selected.append("network")
    if args.listeners and "listeners" not in selected:
        selected.append("listeners")
    if args.ports and "ports" not in selected:
        selected.append("ports")
    return selected


def _run_doctor(args, logfile: str) -> int:
    facts = gather_facts(log_dir=os.path.dirname(logfile) if logfile else "")
    checked = evaluate_doctor(facts)
    print_section("Environment")
    paints = {"ok": C.OK, "warn": C.WARN, "fail": C.BAD}
    for check in checked["checks"]:
        paint = paints.get(check["status"], C.RESET)
        print(f"  {paint}{check['status'].upper():4}{C.RESET}  {check['name']}: {check['detail']}")
    payload = _payload(doctor=checked)
    failed = _write_outputs(args, payload)
    if logfile and not args.silent:
        print(f"\n  {C.MUTED}Log: {logfile}{C.RESET}")
    if failed or not checked["ok"]:
        return 1
    return 0


def _dispatch(args, logfile: str) -> int:
    selected = _selected_modules(args)
    labels = []
    if getattr(args, "audit", False):
        labels.append("a checkup of this computer")
    elif selected:
        labels.append("a scan of this computer")
    if args.outbound:
        labels.append("a website check")
    if args.lookup:
        labels.append("an address lookup")
    external = bool(args.external)
    if not _confirm_action(", ".join(labels), allow_external=external, assume_yes=args.yes, silent=args.silent):
        return 2

    lookup = None
    outbound = None
    modules = []
    doctor = None
    if getattr(args, "audit", False):
        facts = gather_facts(log_dir=os.path.dirname(logfile) if logfile else "")
        doctor = evaluate_doctor(facts)
        if not args.silent:
            print_section("Environment")
            paints = {"ok": C.OK, "warn": C.WARN, "fail": C.BAD}
            for check in doctor["checks"]:
                paint = paints.get(check["status"], C.RESET)
                print(f"  {paint}{check['status'].upper():4}{C.RESET}  {check['name']}: {check['detail']}")
    if args.lookup:
        target = _prompt_target(args.lookup, "IP or domain")
        if not target:
            print(f"  {C.WARN}No lookup target provided.{C.RESET}")
            return 2
        lookup = lookup_target_ip(target, allow_external=args.external)
        print_lookup_results(lookup)
    if args.outbound:
        target = _prompt_target(args.outbound, "target IP or domain")
        if not target:
            print(f"  {C.WARN}No outbound target provided.{C.RESET}")
            return 2
        want_active = bool(args.outbound_active or args.outbound_aggressive)
        if want_active and not (args.active_ok or args.aggressive_ok):
            print(f"\n  {C.BAD}Active outbound probing needs --active-ok and permission to test the target.{C.RESET}")
            return 2
        outbound = run_outbound_suite(
            target,
            aggressive=want_active,
            rate_limit=args.outbound_rate,
            allow_external=args.external,
        )
        print_outbound_results(outbound)
    if selected:
        try:
            previous = _baseline_findings(args) if getattr(args, "audit", False) else None
            modules = _run_modules(selected, args, auto_mode=True, interactive=False, previous_findings=previous)
        except ValueError as exc:
            print(f"  {C.BAD}{exc}{C.RESET}")
            return 2
        print_summary(modules, show_colors=C.enabled)
    mode = "audit" if getattr(args, "audit", False) else "scan"
    return _finish(args, _payload(modules, outbound=outbound, lookup=lookup, doctor=doctor, mode=mode), logfile)


def _choose_surface(args) -> str:
    """Ask cli, gui, or exit on a bare terminal launch. Pipes and --silent stay on the CLI."""
    if not sys.stdin.isatty() or args.silent:
        return "cli"
    picked = select_option(
        "Open",
        [
            ("cli", "cli", ""),
            ("gui", "gui", "loopback console"),
            ("exit", "exit", ""),
        ],
        C,
    )
    return picked or "exit"


def _interactive(args, logfile: str) -> int:
    if not args.silent:
        _print_identity(allow_external=args.external)
    exit_code = 0
    while True:
        try:
            selected, auto_mode, special = main_menu()
        except EOFError:
            print("\nNo input.")
            return 2
        print("")
        if special == "exit":
            return exit_code

        if special == "lookup":
            if not _confirm_action("an address lookup", allow_external=args.external, assume_yes=args.yes, silent=args.silent):
                continue
            while True:
                print(f"\n  {C.HEADER}:: Look up an address ::{C.RESET}")
                try:
                    target = input(f"  {C.OK}Type a website or address (1 menu, 0 exit):{C.RESET} ").strip()
                except EOFError:
                    return exit_code
                if target == "1":
                    break
                if target == "0":
                    return exit_code
                if not target:
                    continue
                result = lookup_target_ip(target, allow_external=args.external)
                print_lookup_results(result)
                exit_code = max(exit_code, _finish(args, _payload(lookup=result), logfile))
            continue

        if special == "outbound":
            if not _confirm_action("a website check", allow_external=args.external, assume_yes=args.yes, silent=args.silent):
                continue
            aggressive = False
            if not args.silent and sys.stdin.isatty():
                try:
                    answer = input(f"  {C.WARN}Also contact the site with extra checks? (y/N):{C.RESET} ").strip().lower()
                except EOFError:
                    return exit_code
                if answer in {"y", "yes"}:
                    aggressive = _confirm_active("the website check")
            while True:
                print(f"\n  {C.HEADER}:: Check a website ::{C.RESET}")
                try:
                    target = input(f"  {C.OK}Type the website (1 menu, 0 exit):{C.RESET} ").strip()
                except EOFError:
                    return exit_code
                if target == "1":
                    break
                if target == "0":
                    return exit_code
                if not target:
                    continue
                result = run_outbound_suite(target, aggressive=aggressive, allow_external=args.external)
                print_outbound_results(result)
                exit_code = max(exit_code, _finish(args, _payload(outbound=result), logfile))
            continue

        if special == "compare":
            root = _case_root(args)
            try:
                older, newer = resolve_diff_pair([], root)
                changes = diff_findings(load_findings(older), load_findings(newer))
            except (OSError, ValueError) as exc:
                print(f"  {C.WARN}{exc}{C.RESET}")
                continue
            print_match(changes, label=os.path.basename(os.path.dirname(older)))
            continue

        if special == "lan_discovery":
            if not _confirm_action("devices already seen", allow_external=args.external, assume_yes=args.yes, silent=args.silent):
                continue
            while True:
                print(f"  {C.MUTED}Reading devices this computer has already seen...{C.RESET}")
                devices = get_network_devices(allow_external=args.external)
                print_section("Devices already seen")
                rows = [[item["ip"], item["mac"], item.get("vendor") or "Unknown"] for item in devices.get("IPv4") or []]
                if rows:
                    _table_or_lines(["IP address", "MAC address", "Vendor"], rows)
                else:
                    print(f"  {C.MUTED}No devices were already on the list.{C.RESET}")
                try:
                    choice = input(f"\n  {C.OK}[Enter] look again, 1 menu, 0 exit:{C.RESET} ").strip()
                except EOFError:
                    return exit_code
                if choice == "1":
                    break
                if choice == "0":
                    return exit_code
            continue

        is_audit = special == "audit"
        if not _confirm_action(
            "a checkup of this computer" if is_audit else "a scan of this computer",
            allow_external=args.external,
            assume_yes=args.yes,
            silent=args.silent,
        ):
            continue
        menu_choice = None
        discover_override = None
        if "ports" in selected and not auto_mode and sys.stdin.isatty() and not args.fast and not args.silent:
            menu_choice = choose_port_scan_type()
            discover_override = choose_discover()
        try:
            previous = _baseline_findings(args) if is_audit else None
            modules = _run_modules(
                selected,
                args,
                auto_mode=auto_mode,
                interactive=True,
                menu_choice=menu_choice,
                discover_override=discover_override,
                previous_findings=previous,
            )
        except ValueError as exc:
            print(f"  {C.BAD}{exc}{C.RESET}")
            exit_code = max(exit_code, 2)
            continue
        print_summary(modules, show_colors=C.enabled)
        mode = "audit" if is_audit else "scan"
        doctor = None
        if is_audit:
            doctor = evaluate_doctor(gather_facts(log_dir=os.path.dirname(logfile) if logfile else ""))
        exit_code = max(
            exit_code,
            _finish(args, _payload(modules, doctor=doctor, mode=mode), logfile, audit=is_audit),
        )
        print(f"\n  {C.MUTED}https://github.com/denv3rr/network-explorer{C.RESET}\n")


def _option_paths(argv, flags):
    """Split a small subcommand into a case directory, optional host, and paths."""
    case_dir = os.path.join(os.getcwd(), "cases")
    host = None
    paths = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token in flags and index + 1 < len(argv):
            if token == "--case-dir":
                case_dir = argv[index + 1]
            elif token == "--host":
                host = argv[index + 1]
            index += 2
            continue
        paths.append(token)
        index += 1
    return case_dir, host, paths


def run_cases(argv) -> int:
    case_dir, host, paths = _option_paths(argv, {"--case-dir", "--host"})
    if paths:
        print("usage: nex cases [--case-dir DIR] [--host NAME]")
        return 2
    rows = cases_for_host(case_dir, host) if host else list_cases(case_dir)
    print(rule("Cases", C, stamp()))
    if not rows:
        print(f"  {C.MUTED}No cases yet. Run nex audit --yes.{C.RESET}")
        return 0
    print(
        table(
            ["Host", "When", "Findings", "High", "Directory"],
            [[row["host"], row["generated"], row["findings"], row["high"], row["directory"]] for row in rows],
            C,
        )
    )
    return 0


def run_diff(argv) -> int:
    case_dir, _host, paths = _option_paths(argv, {"--case-dir"})
    try:
        older, newer = resolve_diff_pair(paths, case_dir)
        changes = diff_findings(load_findings(older), load_findings(newer))
    except (OSError, ValueError) as exc:
        print(f"Could not read reports: {exc}")
        return 2
    print_match(changes, label=os.path.basename(os.path.dirname(older)))
    return 0


def _watch(args, logfile: str) -> int:
    try:
        interval = parse_interval(args.interval or "15m")
    except ValueError as exc:
        print(f"  {C.BAD}{exc}{C.RESET}")
        return 2
    if not _confirm_action(
        "a repeating local audit",
        allow_external=bool(args.external),
        assume_yes=args.yes,
        silent=args.silent,
    ):
        return 2
    limit = getattr(args, "watch_cycles", None)
    done = 0
    code = 0
    while True:
        done += 1
        if not args.silent:
            print(rule(f"Watch {done}", C, stamp()))
        previous = _baseline_findings(args)
        try:
            modules = _run_modules(
                ["os", "network", "listeners"],
                args,
                auto_mode=True,
                interactive=False,
                previous_findings=previous,
            )
        except ValueError as exc:
            print(f"  {C.BAD}{exc}{C.RESET}")
            return 2
        if done == 1 and not args.silent:
            print_summary(modules, show_colors=C.enabled)
        code = _finish(
            args,
            _payload(modules, mode="audit"),
            logfile,
            show_findings=done == 1 and not args.silent,
            audit=True,
        )
        if limit is not None and done >= int(limit):
            return code
        try:
            time.sleep(interval)
        except KeyboardInterrupt:
            print("\nWatch stopped.")
            return code


def main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if argv and argv[0] == "diff":
        return run_diff(argv[1:])
    if argv and argv[0] == "cases":
        return run_cases(argv[1:])
    if argv and argv[0] == "audit":
        argv = ["--audit", *argv[1:]]
    if argv and argv[0] == "watch":
        argv = ["--watch", *argv[1:]]
    if argv and argv[0] == "ui":
        argv = ["--ui", *argv[1:]]
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 0

    global C
    colored = not args.no_color and (os.environ.get("NEX_COLOR") == "1" or sys.stdout.isatty())
    C = Palette(enabled=colored)
    set_output_color(colored)

    try:
        logfile = setup_logging(silent=args.silent, log_dir=args.log_dir)
    except OSError as exc:
        print(f"Could not set up logging: {exc}")
        return 1

    try:
        if args.ui:
            from ui_app import serve_ui

            root = _case_root(args)
            return serve_ui(root, args.ui_port, open_browser=not args.no_browser)
        if args.doctor:
            if not args.silent:
                print(f"  {C.HEADER}NEX{C.RESET}  {__version__}")
            return _run_doctor(args, logfile)
        if args.watch:
            if not args.silent:
                _print_banner()
            return _watch(args, logfile)
        if not args.silent:
            _print_banner()
        if any([
            args.wifi, args.bluetooth, args.os_check, args.network, args.ports, args.listeners,
            args.all, args.audit, args.outbound, args.lookup,
        ]):
            return _dispatch(args, logfile)
        surface = _choose_surface(args)
        if surface == "exit":
            return 0
        if surface == "gui":
            from ui_app import serve_ui

            root = _case_root(args)
            return serve_ui(root, args.ui_port, open_browser=not args.no_browser, show_banner=False)
        return _interactive(args, logfile)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
