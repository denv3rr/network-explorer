"""Findings and Markdown reports for a completed assessment."""

import json
from typing import Optional

from netutil import ip_sort_key, is_global_ip, json_safe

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

_PLAIN_SERVICE = {
    21: "old file transfer (FTP)",
    23: "old remote login (Telnet)",
    445: "Windows file sharing",
    1433: "a Microsoft database",
    2375: "Docker's command port",
    3306: "a MySQL database",
    3389: "Remote Desktop",
    5432: "a PostgreSQL database",
    5900: "screen sharing",
    6379: "a data store that may not ask for a password",
    9200: "a search database",
    11211: "a cache that does not check who connects",
    27017: "a database that may not ask for a password",
}


def _listen_action(number: int, *, local_only: bool) -> str:
    name = _PLAIN_SERVICE.get(number, "a program")
    if local_only:
        return f"Only this computer can reach {name}. Leave it unless you do not recognize the program."
    return (
        f"{name[0].upper()}{name[1:]} is waiting for connections. Turn it off if you do not use it. "
        "If this computer is meant to offer it, leave it and keep the firewall on. "
        "Waiting is not proof another computer can connect."
    )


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


_ADVICE = {
    "NEX-OS-FW-OFF": "Turn the firewall on for the network you are using. On Windows that is Windows Security, Firewall & network protection.",
    "NEX-OS-FW-PARTIAL": "Turn on every firewall profile, including Public. A cafe or hotel network uses the Public profile.",
    "NEX-OS-FW-UNKNOWN": "Run the check again. If it still cannot read the firewall, open Windows Security and look at Firewall & network protection yourself.",
    "NEX-OS-FW-PUBLIC": "Turn the Public firewall profile on before joining cafe, hotel, or other shared Wi-Fi.",
    "NEX-OS-AV-MISSING": "Turn on Windows Security virus protection, or confirm that another antivirus product you installed is on.",
    "NEX-OS-DEFENDER-RTP": "Open Virus & threat protection and confirm real-time protection is on. If another antivirus is installed, confirm that product is the one protecting this PC.",
    "NEX-OS-SECUREBOOT": "Turn Secure Boot on in the PC firmware only if the manufacturer says this model supports it.",
    "NEX-OS-BITLOCKER": "Turn on device encryption for this drive, and store the recovery key somewhere that is not only on this PC.",
    "NEX-OS-PASSWORD": "Set a minimum password length above 0 so a local account cannot have a blank password.",
    "NEX-OS-LOCKOUT": "A lockout limit stops endless password guesses. Set one on a shared PC. A single home account can leave this.",
    "NEX-OS-ADMIN-GUEST": "Remove Guest from the Administrators group. A guest account should not be able to change the PC.",
    "NEX-OS-SMB-SIGNING": "Turn on required SMB signing if this PC shares files. If it shares nothing, you can leave this.",
    "NEX-OS-RDP-NLA": "Turn on Network Level Authentication for Remote Desktop, or turn Remote Desktop off if you never use it.",
    "NEX-OS-RDP": "Remote Desktop is on and asks for a password first. Turn it off if you never connect to this PC from another computer.",
    "NEX-OS-UPDATES": "Open Windows Update, or the system updater, and install updates. The newest one on record is more than 60 days old.",
    "NEX-WIFI-OPEN": "This is a network nearby, not one you are required to join. Do not use it for mail, banking, or passwords.",
    "NEX-WIFI-WEP": "Do not join this network. WEP is an old Wi-Fi password system. Use a network that says WPA2 or WPA3.",
    "NEX-WIFI-CURRENT": "You are connected to weak Wi-Fi. Avoid passwords and payments on it, or ask whoever runs the network to use WPA2 or WPA3.",
    "NEX-OS-PROXY": "Traffic may pass through another computer first. That is normal at work. At home, turn the proxy off unless you set it up.",
    "NEX-OS-DNS": "These are the address books this computer uses. Nothing to change unless the list is not the one you chose.",
    "NEX-OS-DNS-PUBLIC": "A public address book such as 1.1.1.1 or 8.8.8.8 is normal if you chose it. If you did not, set DNS back to your router.",
    "NEX-OS-AUTOLOGON": "Turn off automatic sign-in so this PC asks for a password at startup. In netplwiz, check Users must enter a user name and password.",
    "NEX-OS-GUEST": "Turn the Guest account off. A guest sign-in is a shared door into this PC.",
    "NEX-OS-PASSWORD-OPTIONAL": "Give this account a password, or disable the account if nobody uses it.",
    "NEX-OS-PASSWORD-NEVER": "A password that never expires is normal on a home PC you alone use. On a shared PC, set an expiration.",
    "NEX-OS-UAC": "Turn User Account Control back on. It asks before a program changes this PC.",
    "NEX-OS-UAC-PROMPT": "User Account Control is on, but it does not ask before an administrator program runs. Set it to ask.",
    "NEX-OS-SMB1": "Turn off SMBv1. It is an old file-sharing protocol, and current Windows sharing does not need it.",
    "NEX-OS-SSH-ROOT": "Set SSH so root cannot sign in with a password. prohibit-password or no are the usual choices.",
    "NEX-OS-SSH-EMPTY": "Set SSH to refuse accounts that have no password.",
    "NEX-WEB-HTTPS": "The site did not answer on a secure address. Do not type a password on a page whose address starts with http://.",
    "NEX-WEB-HEADERS": "The site is missing a few protective labels. That is for the person who runs the site to fix, not a switch on your PC.",
    "NEX-WEB-COOKIES": "A cookie from that site is missing a safety flag. That is for the site owner to fix.",
    "NEX-TLS-EXPIRED": "The site's certificate date has passed. Do not ignore a browser warning there until the site owner renews it.",
    "NEX-TLS-SOON": "The site's certificate expires within 30 days. The site owner should renew it before that date.",
    "NEX-TLS-ERROR": "This check could not read the certificate. If the browser also warns you, do not continue past that warning.",
    "NEX-PORT-FAILED": "Run the port check again. If it fails the same way, the message above is the reason.",
}


def _advice(finding_id: str, action: str) -> str:
    if action:
        return action
    if finding_id.startswith("NEX-MODULE-"):
        return "Run that check again. If it keeps failing, the message above is the reason."
    if finding_id.startswith("NEX-UNAVAILABLE-"):
        return "Nothing to change. This check is not available on this computer."
    return _ADVICE.get(finding_id, "")


def _add(
    findings: list,
    severity: str,
    title: str,
    detail: str,
    *,
    finding_id: str,
    subject: str = "",
    evidence: str = "",
    action: str = "",
) -> None:
    item = {
        "id": finding_id,
        "severity": severity,
        "title": title,
        "detail": detail,
        "subject": subject,
    }
    advice = _advice(finding_id, action)
    if advice:
        item["action"] = advice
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
        elif module == "listeners":
            _findings_from_listeners(
                findings,
                str(result.get("host") or "localhost"),
                result.get("listeners") or [],
            )
        elif module == "ports":
            _findings_ports(findings, result, skip_socket_table=skip_socket_table)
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
    """One firewall sentence. Prefer a binding other computers can reach."""
    local = []
    beyond = []
    for row in rows or []:
        reach = row.get("reachability") if isinstance(row.get("reachability"), dict) else None
        detail = str(reach.get("detail") or "").strip() if reach else ""
        if not detail:
            continue
        if str(row.get("exposure") or "") == "local":
            if detail not in local:
                local.append(detail)
        elif detail not in beyond:
            beyond.append(detail)
    chosen = beyond[0] if beyond else (local[0] if local else "")
    return f" {chosen}" if chosen else ""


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
                action=_listen_action(number, local_only=True),
            )
            continue
        if note:
            risk = note[1].replace("reachable", "listening beyond loopback")
            detail = risk + " A listening socket does not by itself prove that other machines can connect." + reach
            severity = note[0]
            title = f"{host} is listening on TCP/{number}"
            action = _listen_action(number, local_only=False)
        else:
            detail = (
                "The socket is bound beyond loopback. It is not on the short list of services "
                "this check calls out by name. A listening socket does not prove that another computer can connect."
                + reach
            )
            severity = "info"
            title = f"{host} is listening on TCP/{number}"
            action = (
                "A program is accepting network connections. If you know the program, you can leave it. "
                "If you do not, quit the program or ask whoever set the computer up."
            )
        _add(
            findings,
            severity,
            title,
            detail,
            finding_id=f"NEX-LISTEN-{number}",
            subject=host,
            evidence=evidence,
            action=action,
        )


def _findings_ports(findings: list, result: dict, *, skip_socket_table: bool = False) -> None:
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
                action=(
                    f"This computer connected to {_PLAIN_SERVICE.get(number, 'that service')}. "
                    "If that computer is yours and you do not use it, turn the service off. This check did not try to log in."
                ),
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
        public = [server for server in ordered if is_global_ip(server)]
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
    _findings_sign_in(findings, baseline)


def _findings_sign_in(findings: list, baseline: dict) -> None:
    autologon = baseline.get("autologon") if isinstance(baseline.get("autologon"), dict) else {}
    if autologon.get("enabled") is True:
        user = str(autologon.get("user") or "").strip()
        detail = "Automatic sign-in is on."
        if user:
            detail = f"Automatic sign-in is on for {user}. Anyone who can start this PC is signed in as that account."
        _add(
            findings,
            "high",
            "Automatic sign-in is on",
            detail,
            finding_id="NEX-OS-AUTOLOGON",
            subject=user or "autologon",
            evidence="AutoAdminLogon=1",
        )
    uac = baseline.get("uac") if isinstance(baseline.get("uac"), dict) else {}
    if uac.get("enabled") == "off":
        _add(
            findings,
            "high",
            "User Account Control is off",
            "Programs can change this PC without asking.",
            finding_id="NEX-OS-UAC",
            subject="uac",
            evidence="EnableLUA=0",
        )
    elif uac.get("prompt") == "silent":
        _add(
            findings,
            "medium",
            "User Account Control does not ask",
            "An administrator program can run without a prompt.",
            finding_id="NEX-OS-UAC-PROMPT",
            subject="uac",
            evidence="ConsentPromptBehaviorAdmin=0",
        )
    if baseline.get("smb1") is True:
        _add(
            findings,
            "high",
            "SMBv1 is enabled",
            "The server still offers the old SMB protocol.",
            finding_id="NEX-OS-SMB1",
            subject="smb",
            evidence="EnableSMB1Protocol=true",
        )
    guest_reported = False
    for account in baseline.get("local_accounts") or []:
        if not isinstance(account, dict) or not account.get("enabled"):
            continue
        name = str(account.get("name") or "").strip()
        if not name:
            continue
        if (account.get("guest") or name.lower() == "guest") and not guest_reported:
            guest_reported = True
            _add(
                findings,
                "medium",
                "The Guest account is enabled",
                "Guest can sign in on this PC.",
                finding_id="NEX-OS-GUEST",
                subject="Guest",
            )
        if account.get("password_required") is False:
            _add(
                findings,
                "high",
                f"{name} does not require a password",
                "The account can sign in with an empty password.",
                finding_id="NEX-OS-PASSWORD-OPTIONAL",
                subject=name,
            )
        if account.get("password_never_expires") is True:
            _add(
                findings,
                "low",
                f"The password for {name} never expires",
                "The account is enabled and its password is set not to expire.",
                finding_id="NEX-OS-PASSWORD-NEVER",
                subject=name,
            )
    ssh = baseline.get("ssh") if isinstance(baseline.get("ssh"), dict) else {}
    if str(ssh.get("permit_root") or "").lower() == "yes":
        _add(
            findings,
            "medium",
            "SSH allows root to sign in with a password",
            "PermitRootLogin is yes in the main sshd configuration.",
            finding_id="NEX-OS-SSH-ROOT",
            subject="sshd",
            evidence="PermitRootLogin yes",
        )
    if str(ssh.get("empty_passwords") or "").lower() == "yes":
        _add(
            findings,
            "high",
            "SSH allows accounts with no password",
            "PermitEmptyPasswords is yes in the main sshd configuration.",
            finding_id="NEX-OS-SSH-EMPTY",
            subject="sshd",
            evidence="PermitEmptyPasswords yes",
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
            if finding.get("action") and not finding.get("suppressed"):
                lines.append(f"  - Do this: {finding['action']}")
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
