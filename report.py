"""Findings and Markdown reports for a completed assessment."""

import json
from typing import Optional

from netutil import ip_sort_key, is_nonpublic_ip, json_safe

# Exposure notes for services that are commonly risky to leave reachable.
# These are labels for the operator, not instructions for using the service.
EXPOSURE_NOTES = {
    21: ("medium", "FTP sends credentials in cleartext."),
    23: ("high", "Telnet sends credentials in cleartext."),
    445: ("medium", "SMB is reachable."),
    1433: ("medium", "SQL Server is reachable."),
    2375: ("medium", "The Docker API is reachable."),
    3306: ("medium", "MySQL is reachable."),
    3389: ("medium", "Remote Desktop is reachable."),
    5432: ("medium", "PostgreSQL is reachable."),
    5900: ("medium", "VNC is reachable."),
    6379: ("high", "Redis is reachable. Confirm that it requires authentication."),
    9200: ("medium", "Elasticsearch is reachable."),
    11211: ("high", "Memcached is reachable and does not authenticate clients."),
    27017: ("high", "MongoDB is reachable. Confirm that it requires authentication."),
}

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def posture_level(value: str) -> str:
    """Classify a firewall or antivirus status word.

    ``inactive`` contains the letters of ``active``, so the negative words
    have to win.
    """
    text = (value or "").lower()
    if any(token in text for token in ("inactive", "disabled", "not_found", "not found")):
        return "bad"
    if text == "off" or text.endswith(" off") or " off" in text:
        return "bad"
    if any(token in text for token in ("partial", "unknown", "empty", "warning")):
        return "warn"
    if any(token in text for token in ("active", "detected", "enabled")):
        return "ok"
    return "warn"


def _add(
    findings: list,
    severity: str,
    title: str,
    detail: str,
    *,
    finding_id: str,
    subject: str = "",
    evidence: str = "",
) -> None:
    item = {
        "id": finding_id,
        "severity": severity,
        "title": title,
        "detail": detail,
        "subject": subject,
    }
    if evidence:
        item["evidence"] = evidence
    findings.append(item)


def _listeners_cover_local_ports(modules) -> bool:
    """True when this run already has a successful listening-socket inventory.

    ``--all`` runs that inventory and a local port scan. The port scan reads
    the same socket table, so its listener findings would repeat the inventory
    under the host's IP instead of its name.
    """
    for entry in modules or []:
        if not isinstance(entry, dict) or entry.get("module") != "listeners":
            continue
        if entry.get("status") == "error":
            continue
        result = entry.get("result")
        if isinstance(result, dict) and result.get("status") != "error" and "listeners" in result:
            return True
    return False


def build_findings(modules, outbound: Optional[dict] = None) -> list[dict]:
    findings: list[dict] = []
    skip_socket_table = _listeners_cover_local_ports(modules)
    for entry in modules or []:
        if not isinstance(entry, dict):
            continue
        module = entry.get("module") or "module"
        if entry.get("status") == "error" and entry.get("error"):
            _add(
                findings,
                "low",
                f"{module} failed",
                str(entry["error"]),
                finding_id=f"NEX-MODULE-{module.upper()}",
                subject=module,
            )
            continue
        result = entry.get("result")
        if not isinstance(result, dict):
            continue
        if module == "os":
            _findings_os(findings, result)
        elif module == "wifi":
            _findings_wifi(findings, result)
        elif module in {"ports", "listeners"}:
            _findings_ports(
                findings,
                result if module == "ports" else {"inventory": result},
                skip_socket_table=module == "ports" and skip_socket_table,
            )
        elif result.get("status") in {"unavailable", "no_adapter", "unsupported"}:
            _add(
                findings,
                "info",
                f"{module} was not available",
                str(result.get("note") or result.get("error") or "The check did not run."),
                finding_id=f"NEX-UNAVAILABLE-{module.upper()}",
                subject=module,
                evidence=str(result.get("note") or result.get("error") or ""),
            )
        elif result.get("error"):
            _add(
                findings,
                "low",
                f"{module} failed",
                str(result["error"]),
                finding_id=f"NEX-MODULE-{module.upper()}",
                subject=module,
            )

    if outbound:
        _findings_outbound(findings, outbound)

    findings = _dedupe(findings)
    findings.sort(key=lambda item: (_SEVERITY_ORDER.get(item["severity"], 9), str(item.get("id") or "")))
    return findings


def _dedupe(findings: list) -> list:
    seen = set()
    unique = []
    for item in findings:
        key = (item.get("id"), item.get("subject"), item.get("title"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _findings_os(findings: list, result: dict) -> None:
    data = result.get("data") if isinstance(result.get("data"), dict) else result
    firewall = data.get("firewall")
    if firewall:
        level = posture_level(str(firewall))
        if level == "bad":
            _add(
                findings,
                "high",
                "Host firewall is off",
                "The host firewall is not enforcing.",
                finding_id="NEX-OS-FW-OFF",
                subject="firewall",
            )
        elif str(firewall).lower() == "partial":
            _add(
                findings,
                "medium",
                "Host firewall is only partly on",
                "At least one firewall profile is off.",
                finding_id="NEX-OS-FW-PARTIAL",
                subject="firewall",
            )
        elif level == "warn":
            _add(
                findings,
                "info",
                "Firewall state is unknown",
                "The check could not read firewall state.",
                finding_id="NEX-OS-FW-UNKNOWN",
                subject="firewall",
            )
    profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
    if profiles.get("Public") == "off" and posture_level(str(firewall or "")) != "bad":
        _add(
            findings,
            "medium",
            "Public firewall profile is off",
            "The Public network profile is not enforcing.",
            finding_id="NEX-OS-FW-PUBLIC",
            subject="firewall",
        )
    antivirus = data.get("antivirus")
    if antivirus and posture_level(str(antivirus)) == "bad":
        _add(
            findings,
            "medium",
            "No antivirus product was registered",
            "The operating system did not report a registered antivirus product.",
            finding_id="NEX-OS-AV-MISSING",
            subject="antivirus",
        )
    if data.get("defender_realtime") == "off":
        products = [str(name) for name in (data.get("antivirus_products") or [])]
        others = [name for name in products if "defender" not in name.lower()]
        if others:
            _add(
                findings,
                "medium",
                "Microsoft Defender real-time protection is off",
                "Another antivirus product is registered ("
                + ", ".join(others)
                + "). Confirm that it is protecting this PC.",
                finding_id="NEX-OS-DEFENDER-RTP",
                subject="defender",
                evidence="RealTimeProtectionEnabled=false",
            )
        else:
            _add(
                findings,
                "high",
                "Microsoft Defender real-time protection is off",
                "Real-time protection is off and no other antivirus product was registered.",
                finding_id="NEX-OS-DEFENDER-RTP",
                subject="defender",
                evidence="RealTimeProtectionEnabled=false",
            )
    baseline = data.get("baseline") if isinstance(data.get("baseline"), dict) else None
    if baseline:
        _findings_baseline(findings, baseline)


def _findings_wifi(findings: list, result: dict) -> None:
    for network in result.get("networks") or []:
        if not isinstance(network, dict):
            continue
        auth = str(network.get("auth") or "").lower()
        ssid = network.get("ssid") or "<hidden>"
        if not auth:
            continue
        if auth in {"open", "open system", "none"} or auth.startswith("open"):
            _add(
                findings,
                "medium",
                f"Open Wi-Fi network {ssid}",
                "This network does not use WPA authentication.",
                finding_id="NEX-WIFI-OPEN",
                subject=str(ssid),
            )
        elif "wep" in auth:
            _add(
                findings,
                "medium",
                f"WEP network {ssid}",
                "WEP is an obsolete Wi-Fi protection.",
                finding_id="NEX-WIFI-WEP",
                subject=str(ssid),
            )


def _listener_evidence(row: dict) -> str:
    process = row.get("process") or ""
    pid = row.get("pid")
    owner = process or "unknown process"
    if pid is not None:
        owner += f" pid {pid}"
    text = f"{row.get('protocol', 'tcp')}/{row.get('port')} bound to {row.get('address')} ({owner}, {row.get('exposure') or 'unknown'})"
    reach = row.get("reachability") if isinstance(row.get("reachability"), dict) else None
    if reach and reach.get("state"):
        text += f"; firewall {reach.get('state')}"
    return text


def _reach_clause(rows: list) -> str:
    seen = []
    for row in rows or []:
        reach = row.get("reachability") if isinstance(row.get("reachability"), dict) else None
        detail = str(reach.get("detail") or "").strip() if reach else ""
        if detail and detail not in seen:
            seen.append(detail)
    if not seen:
        return ""
    return " " + seen[0]


def _findings_from_listeners(findings: list, host: str, listeners: list) -> None:
    grouped = {}
    for row in listeners or []:
        if not isinstance(row, dict) or row.get("protocol", "tcp") != "tcp":
            continue
        try:
            number = int(row.get("port"))
        except (TypeError, ValueError):
            continue
        grouped.setdefault(number, []).append(row)
    for number, rows in sorted(grouped.items()):
        note = EXPOSURE_NOTES.get(number)
        exposures = {str(row.get("exposure") or "") for row in rows}
        local_only = exposures <= {"local"}
        if local_only and not note:
            continue
        evidence = "; ".join(_listener_evidence(row) for row in rows[:6])
        reach = _reach_clause(rows)
        if local_only:
            _add(
                findings,
                "info",
                f"TCP/{number} is listening on loopback only",
                "The socket is not bound to a LAN or public address. " + note[1] + reach,
                finding_id=f"NEX-LISTEN-{number}",
                subject=host,
                evidence=evidence,
            )
            continue
        if note:
            risk = note[1].replace("reachable", "listening beyond loopback")
            detail = risk + " A listening socket does not by itself prove that other machines can connect." + reach
            severity = note[0]
            title = f"{host} is listening on TCP/{number}"
        else:
            detail = (
                "The socket is bound beyond loopback. It is not on the short list of services "
                "this check calls out by name. A listening socket does not prove that another computer can connect."
                + reach
            )
            severity = "info"
            title = f"{host} is listening on TCP/{number}"
        _add(
            findings,
            severity,
            title,
            detail,
            finding_id=f"NEX-LISTEN-{number}",
            subject=host,
            evidence=evidence,
        )


def _findings_ports(findings: list, result: dict, *, skip_socket_table: bool = False) -> None:
    if "inventory" in result and isinstance(result.get("inventory"), dict):
        inventory = result["inventory"]
        host = str(inventory.get("host") or "localhost")
        _findings_from_listeners(findings, host, inventory.get("listeners") or [])
        return
    if result.get("error") and "open_ports" not in result and not any(
        isinstance(value, dict) and "open_ports" in value for value in result.values()
    ):
        _add(
            findings,
            "low",
            "Port scan failed",
            str(result["error"]),
            finding_id="NEX-PORT-FAILED",
            subject="ports",
        )
        return
    for host, info in result.items():
        if not isinstance(info, dict):
            continue
        if info.get("error"):
            _add(
                findings,
                "low",
                f"Port scan did not run for {host}",
                str(info["error"]),
                finding_id="NEX-PORT-FAILED",
                subject=str(host),
            )
        listeners = info.get("listeners")
        if isinstance(listeners, list) and listeners:
            if skip_socket_table and info.get("method") == "socket-table":
                continue
            _findings_from_listeners(findings, str(host), listeners)
            continue
        if info.get("protocol", "tcp") == "udp":
            continue
        for port in info.get("open_ports") or {}:
            try:
                number = int(port)
            except (TypeError, ValueError):
                continue
            note = EXPOSURE_NOTES.get(number)
            if not note:
                continue
            _add(
                findings,
                note[0],
                f"{host} accepted TCP/{number}",
                note[1] + " This was a connect scan, so the bind address is not known.",
                finding_id=f"NEX-PORT-{number}",
                subject=str(host),
            )


def _findings_outbound(findings: list, outbound: dict) -> None:
    webdns = outbound.get("webdns") if isinstance(outbound.get("webdns"), dict) else {}
    web = webdns.get("web") if isinstance(webdns.get("web"), dict) else {}
    note = str(web.get("scheme_note") or "")
    target = str(web.get("target") or "")
    if "HTTPS was unreachable" in note:
        _add(
            findings,
            "medium",
            "Site did not offer HTTPS",
            note,
            finding_id="NEX-WEB-HTTPS",
            subject=target,
        )
    missing = web.get("missing_security") or []
    if missing:
        _add(
            findings,
            "medium",
            "Security headers are missing",
            ", ".join(str(item) for item in missing),
            finding_id="NEX-WEB-HEADERS",
            subject=target,
        )
    cookies = web.get("cookie_issues") or []
    if cookies:
        _add(
            findings,
            "low",
            "Cookie flags are missing",
            ", ".join(str(item) for item in cookies),
            finding_id="NEX-WEB-COOKIES",
            subject=target,
        )
    ssl_info = webdns.get("ssl") if isinstance(webdns.get("ssl"), dict) else {}
    days = ssl_info.get("days_remaining")
    if ssl_info.get("expired") or (isinstance(days, int) and days < 0):
        _add(
            findings,
            "high",
            "TLS certificate is expired",
            ssl_info.get("error") or str(ssl_info.get("expiry") or ""),
            finding_id="NEX-TLS-EXPIRED",
            subject=target,
        )
    elif isinstance(days, int) and days <= 30:
        _add(
            findings,
            "medium",
            "TLS certificate expires soon",
            f"{days} days remaining.",
            finding_id="NEX-TLS-SOON",
            subject=target,
        )
    elif ssl_info.get("error"):
        _add(
            findings,
            "low",
            "TLS check failed",
            str(ssl_info["error"]),
            finding_id="NEX-TLS-ERROR",
            subject=target,
        )


def _findings_baseline(findings: list, baseline: dict) -> None:
    from baseline import update_is_stale

    if baseline.get("secure_boot") == "off":
        _add(
            findings,
            "medium",
            "Secure Boot is off",
            "The firmware reported Secure Boot disabled.",
            finding_id="NEX-OS-SECUREBOOT",
            subject="secure-boot",
        )
    for volume in baseline.get("encryption") or []:
        if isinstance(volume, dict) and volume.get("protection") == "off":
            mount = volume.get("mount") or "volume"
            _add(
                findings,
                "high",
                f"Disk encryption is off for {mount}",
                "The operating system reported this volume as not protected.",
                finding_id="NEX-OS-BITLOCKER",
                subject=str(mount),
            )
    password = baseline.get("password") if isinstance(baseline.get("password"), dict) else {}
    if password.get("minimum_length") == 0:
        _add(
            findings,
            "medium",
            "Minimum password length is 0",
            "Local accounts can use an empty password.",
            finding_id="NEX-OS-PASSWORD",
            subject="password-policy",
            evidence="Minimum password length: 0",
        )
    lockout = str(password.get("lockout_threshold") or "").lower()
    if lockout in {"never", "0"}:
        _add(
            findings,
            "low",
            "Account lockout is not configured",
            "The lockout threshold is never.",
            finding_id="NEX-OS-LOCKOUT",
            subject="password-policy",
        )
    for name in baseline.get("admins") or []:
        if str(name).strip().lower() == "guest":
            _add(
                findings,
                "high",
                "Guest is a local administrator",
                "The Guest account is a member of Administrators.",
                finding_id="NEX-OS-ADMIN-GUEST",
                subject="Guest",
            )
    if baseline.get("smb_signing_required") is False:
        _add(
            findings,
            "medium",
            "SMB signing is not required",
            "The server will accept unsigned SMB sessions.",
            finding_id="NEX-OS-SMB-SIGNING",
            subject="smb",
            evidence="RequireSecuritySignature=false",
        )
    rdp = baseline.get("rdp") if isinstance(baseline.get("rdp"), dict) else {}
    if rdp.get("enabled") is True and rdp.get("nla") is False:
        _add(
            findings,
            "high",
            "Remote Desktop is enabled without Network Level Authentication",
            "NLA is off, so the host can present a session before the client authenticates.",
            finding_id="NEX-OS-RDP-NLA",
            subject="rdp",
        )
    elif rdp.get("enabled") is True:
        _add(
            findings,
            "low",
            "Remote Desktop is enabled",
            "Network Level Authentication is required.",
            finding_id="NEX-OS-RDP",
            subject="rdp",
        )
    if baseline.get("last_update") and update_is_stale(str(baseline.get("last_update"))):
        label = baseline.get("last_update_id") or baseline.get("last_update")
        _add(
            findings,
            "medium",
            "Installed updates look old",
            f"The newest hotfix on record is {label}, more than 60 days ago.",
            finding_id="NEX-OS-UPDATES",
            subject="updates",
            evidence=str(baseline.get("last_update")),
        )
    wifi = baseline.get("wifi") if isinstance(baseline.get("wifi"), dict) else {}
    auth = str(wifi.get("auth") or "").lower()
    state = str(wifi.get("state") or "").lower()
    if state == "connected" and wifi.get("ssid") and (auth in {"open", "open system", "none"} or auth.startswith("open")):
        _add(
            findings,
            "medium",
            f"This PC is joined to open Wi-Fi {wifi.get('ssid')}",
            "The current association does not use WPA.",
            finding_id="NEX-WIFI-CURRENT",
            subject=str(wifi.get("ssid")),
        )
    elif state == "connected" and "wep" in auth:
        _add(
            findings,
            "medium",
            f"This PC is joined to WEP Wi-Fi {wifi.get('ssid')}",
            "WEP is an obsolete Wi-Fi protection.",
            finding_id="NEX-WIFI-CURRENT",
            subject=str(wifi.get("ssid")),
        )
    proxy = baseline.get("proxy") if isinstance(baseline.get("proxy"), dict) else {}
    if proxy.get("enabled"):
        _add(
            findings,
            "info",
            "A WinHTTP proxy is configured",
            str(proxy.get("server") or "proxy enabled"),
            finding_id="NEX-OS-PROXY",
            subject="proxy",
        )
    servers = []
    for item in baseline.get("dns") or []:
        if not isinstance(item, dict):
            continue
        for server in item.get("servers") or []:
            text = str(server).strip()
            if text and text not in servers:
                servers.append(text)
    if servers:
        ordered = sorted(servers, key=ip_sort_key)
        _add(
            findings,
            "info",
            "DNS resolvers in use",
            ", ".join(ordered),
            finding_id="NEX-OS-DNS",
            subject="dns",
            evidence="DNS servers: " + ", ".join(ordered),
        )
        public = [server for server in ordered if not is_nonpublic_ip(server)]
        if public:
            _add(
                findings,
                "low",
                "A DNS resolver is outside the local network",
                ", ".join(public) + ". This is recorded so a change since the last case is visible.",
                finding_id="NEX-OS-DNS-PUBLIC",
                subject="dns",
                evidence="DNS servers: " + ", ".join(public),
            )


def render_markdown(payload: dict) -> str:
    lines = [
        "# Network Explorer report",
        "",
        f"- Version: {payload.get('version', '')}",
        f"- Generated: {payload.get('generated', '')}",
        "",
        "These findings are observations from the checks you ran. They are not a security certification.",
        "",
    ]
    scope = payload.get("scope") if isinstance(payload.get("scope"), dict) else {}
    if scope:
        lines.extend(["## Scope", ""])
        if scope.get("mode"):
            lines.append(f"- Mode: {scope['mode']}")
        for item in scope.get("limitations") or []:
            lines.append(f"- {item}")
        lines.append("")
    lines.extend(["## Findings", ""])
    findings = payload.get("findings") or []
    if not findings:
        lines.append("No findings.")
    else:
        for finding in findings:
            severity = str(finding.get("severity", "info")).upper()
            title = finding.get("title") or "Finding"
            detail = finding.get("detail") or ""
            ident = finding.get("id") or ""
            prefix = f"`{ident}` " if ident else ""
            suffix = " _(suppressed)_" if finding.get("suppressed") else ""
            lines.append(f"- **{severity}** — {prefix}{title}. {detail}{suffix}".rstrip())
            if finding.get("evidence"):
                lines.append(f"  - Evidence: {finding['evidence']}")
    lines.extend(["", "## Results", ""])
    lines.append("```json")
    public = {
        "modules": payload.get("modules") or [],
        "lookup": payload.get("lookup"),
        "outbound": _outbound_for_report(payload.get("outbound")),
        "doctor": payload.get("doctor"),
    }
    lines.append(json.dumps(json_safe(public), indent=2))
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def _outbound_for_report(outbound):
    """Keep the report focused on defensive header, certificate, and DNS facts."""
    if not isinstance(outbound, dict):
        return outbound
    webdns = outbound.get("webdns") if isinstance(outbound.get("webdns"), dict) else {}
    kept = {}
    for key in ("web", "ssl", "dns", "paths"):
        if key in webdns:
            kept[key] = webdns[key]
    return {"_meta": outbound.get("_meta"), "webdns": kept}


def decide_exit_code(
    *,
    strict: bool,
    findings,
    write_failed: bool,
    usage: bool = False,
    module_failed: bool = False,
) -> int:
    if usage:
        return 2
    if write_failed or module_failed:
        return 1
    if strict and any(
        item.get("severity") == "high" and not item.get("suppressed") for item in findings or []
    ):
        return 1
    return 0
