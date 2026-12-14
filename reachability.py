"""Whether a listening socket is likely to accept a connection from another computer.

The socket table shows a bind. It does not show that the host firewall will
pass the handshake. These judgments are read from inbound rules. They are not
a proof: a program-specific allow rule can still permit a port that no
port rule names, and a remote connect is the only proof that the path is open.
"""

import json
import logging
import platform
from typing import Optional

from netutil import run_command
from os_security import parse_netsh_firewall

_CACHE = None


def reset_firewall_cache() -> None:
    global _CACHE
    _CACHE = None


def parse_netsh_inbound_rules(text: str) -> list:
    """Parse ``netsh advfirewall firewall show rule name=all dir=in``."""
    rules = []
    current = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.lower() == "ok." or set(line) <= {"-"}:
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "rule name":
            if current:
                rules.append(current)
            current = {
                "name": value,
                "enabled": "",
                "direction": "",
                "profiles": "",
                "protocol": "",
                "local_port": "",
                "action": "",
            }
            continue
        if current is None:
            continue
        if key == "enabled":
            current["enabled"] = value
        elif key == "direction":
            current["direction"] = value
        elif key == "profiles":
            current["profiles"] = value
        elif key == "protocol":
            current["protocol"] = value
        elif key == "localport":
            current["local_port"] = value
        elif key == "action":
            current["action"] = value
    if current:
        rules.append(current)
    return rules


def parse_port_filter(spec: str):
    """Return ``any``, ``unparsed``, or a set of (``port``, n) and (``range``, a, b)."""
    text = (spec or "").strip()
    if not text:
        return "unparsed"
    if text.lower() == "any":
        return "any"
    found = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part or ":" in part:
            # netsh uses 8000-8010. ufw uses 8000:8010.
            left, right = part.replace(":", "-", 1).split("-", 1)
            if left.strip().isdigit() and right.strip().isdigit():
                start, end = int(left), int(right)
                if 1 <= start <= end <= 65535:
                    found.add(("range", start, end))
            continue
        if part.isdigit():
            number = int(part)
            if 1 <= number <= 65535:
                found.add(("port", number))
    return found or "unparsed"


def port_filter_matches(ports, number: int) -> bool:
    if ports in {"any", "unparsed"}:
        return False
    for item in ports:
        if item[0] == "port" and item[1] == number:
            return True
        if item[0] == "range" and item[1] <= number <= item[2]:
            return True
    return False


def _profiles(value: str) -> set:
    text = (value or "").strip().lower()
    if not text or text in {"any", "all"}:
        return {"any"}
    return {part.strip() for part in text.replace(";", ",").split(",") if part.strip()}


def _rule_targets(rule: dict, protocol: str, port: int) -> bool:
    """True for an enabled inbound rule for this protocol and port. Profile is separate."""
    if str(rule.get("enabled") or "").lower() not in {"yes", "true", "enabled"}:
        return False
    direction = str(rule.get("direction") or "in").lower()
    if direction not in {"in", "inbound"}:
        return False
    rule_protocol = str(rule.get("protocol") or "").lower()
    if rule_protocol not in {protocol, "any"}:
        return False
    return port_filter_matches(parse_port_filter(str(rule.get("local_port") or "")), port)


def _profile_match(rule: dict, active: list) -> str:
    """``yes``, ``no``, or ``unknown`` when the active profile was not read.

    An empty active list must not make a Domain or Private rule match. A rule
    that says Any can still be judged.
    """
    profiles = _profiles(str(rule.get("profiles") or ""))
    if "any" in profiles:
        return "yes"
    if not active:
        return "unknown"
    active_names = {str(name).strip().lower() for name in active}
    return "yes" if profiles & active_names else "no"


def inbound_rules_from_text(text: str):
    """Parse a netsh rule listing. An error or a bare ``Ok.`` stays unknown."""
    body = text or ""
    lowered = body.lower()
    if "rule name" in lowered or "no rules match" in lowered:
        return parse_netsh_inbound_rules(body)
    return None


def judge_reachability(row: dict, snapshot: Optional[dict]) -> dict:
    """Classify one listener. ``snapshot`` comes from the local firewall."""
    exposure = str((row or {}).get("exposure") or "unknown")
    if exposure == "local":
        return {
            "state": "local",
            "detail": "Bound to loopback. Other computers do not reach this socket.",
        }
    snapshot = snapshot or {}
    firewall = str(snapshot.get("firewall") or "unknown").lower()
    if firewall in {"inactive", "off", "disabled"}:
        return {
            "state": "not-enforcing",
            "detail": "The host firewall is not enforcing, so a remote computer may be able to connect.",
        }
    profiles = snapshot.get("profiles") if isinstance(snapshot.get("profiles"), dict) else {}
    active = [str(name) for name in (snapshot.get("active_profiles") or [])]
    if firewall == "partial":
        if active and all(str(profiles.get(name) or "").lower() == "off" for name in active):
            return {
                "state": "not-enforcing",
                "detail": "The active firewall profile is off, so it is not filtering this socket.",
            }
        if not active:
            return {
                "state": "unknown",
                "detail": "The firewall is only partly on, and the active profile was not read.",
            }
    if firewall not in {"active", "partial"}:
        return {
            "state": "unknown",
            "detail": "Firewall state was not read, so reachability is unknown.",
        }
    rules = snapshot.get("rules")
    if not isinstance(rules, list):
        return {
            "state": "unknown",
            "detail": str(snapshot.get("note") or "Inbound rules were not read, so reachability is unknown."),
        }
    try:
        port = int(row.get("port"))
    except (TypeError, ValueError):
        return {"state": "unknown", "detail": "The socket has no numeric port to compare with the firewall."}
    protocol = str(row.get("protocol") or "tcp").lower()
    allowed = []
    blocked = []
    profile_unknown = False
    for rule in rules:
        if not isinstance(rule, dict) or not _rule_targets(rule, protocol, port):
            continue
        match = _profile_match(rule, active)
        if match == "unknown":
            profile_unknown = True
            continue
        if match != "yes":
            continue
        action = str(rule.get("action") or "").lower()
        if action == "allow":
            allowed.append(rule)
        elif action in {"block", "deny"}:
            blocked.append(rule)
    if not allowed and not blocked and profile_unknown:
        return {
            "state": "unknown",
            "detail": "The active firewall profile was not read, so a profile-specific rule could not be judged.",
        }
    if allowed and blocked:
        return {
            "state": "mixed",
            "rule": str(allowed[0].get("name") or ""),
            "detail": (
                f"Allow rule '{allowed[0].get('name')}' and block rule '{blocked[0].get('name')}' "
                "both name this port. Windows picks one by specificity."
            ),
        }
    if allowed:
        name = str(allowed[0].get("name") or "allow rule")
        return {
            "state": "allowed",
            "rule": name,
            "detail": f"Inbound allow rule '{name}' matches this port.",
        }
    return {
        "state": "no-allow-rule",
        "detail": (
            "No inbound allow rule names this port. The default policy blocks traffic that no rule allows. "
            "A program-specific rule can still permit it."
        ),
    }


def annotate_listeners(rows: list, snapshot: Optional[dict]) -> list:
    for row in rows or []:
        if isinstance(row, dict):
            row["reachability"] = judge_reachability(row, snapshot)
    return rows


def _windows_active_profiles() -> list:
    raw = run_command(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetConnectionProfile | Select-Object NetworkCategory | ConvertTo-Json -Compress",
        ],
        timeout=20,
    )
    try:
        payload = json.loads((raw or "").strip().lstrip("\ufeff") or "null")
    except ValueError:
        return []
    rows = payload if isinstance(payload, list) else [payload]
    found = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        category = str(row.get("NetworkCategory") or "")
        if category.lower().startswith("domain"):
            name = "Domain"
        elif category.lower().startswith("public"):
            name = "Public"
        elif category.lower().startswith("private"):
            name = "Private"
        else:
            continue
        if name not in found:
            found.append(name)
    return found


def _ufw_rules(text: str) -> list:
    rules = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or "/" not in parts[0]:
            continue
        port_text, protocol = parts[0].split("/", 1)
        action = parts[1].lower()
        if action not in {"allow", "deny", "reject", "limit"}:
            continue
        rules.append(
            {
                "name": f"ufw {parts[0]}",
                "enabled": "Yes",
                "direction": "In",
                "profiles": "Any",
                "protocol": protocol.upper(),
                "local_port": port_text,
                "action": "Allow" if action in {"allow", "limit"} else "Block",
            }
        )
    return rules


def collect_firewall_snapshot() -> dict:
    """Read firewall state and inbound port rules. Failures stay unknown."""
    system = platform.system()
    if system == "Windows":
        summary = parse_netsh_firewall(
            run_command(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=20)
        )
        rules_text = run_command(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=in"],
            timeout=45,
        )
        rules = inbound_rules_from_text(rules_text)
        try:
            active = _windows_active_profiles()
        except Exception:
            logging.debug("active firewall profile failed", exc_info=True)
            active = []
        return {
            "firewall": summary.get("firewall") or "unknown",
            "profiles": summary.get("profiles") or {},
            "active_profiles": active,
            "rules": rules,
            "source": "netsh",
        }
    if system == "Linux":
        from os_security import parse_ufw_status

        text = run_command(["ufw", "status"], timeout=15)
        state = parse_ufw_status(text) if text else "unknown"
        rules = _ufw_rules(text) if state == "active" else ([] if state == "inactive" else None)
        return {
            "firewall": state,
            "profiles": {},
            "active_profiles": [],
            "rules": rules,
            "source": "ufw",
        }
    if system == "Darwin":
        from os_security import parse_macos_firewall

        text = run_command(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=15)
        state = parse_macos_firewall(text)
        detail = "macOS firewall is application-based, so a listening port is not a rule this check can read."
        return {
            "firewall": state,
            "profiles": {},
            "active_profiles": [],
            "rules": None,
            "source": "socketfilterfw",
            "note": detail,
        }
    return {
        "firewall": "unknown",
        "profiles": {},
        "active_profiles": [],
        "rules": None,
        "source": "",
    }


def load_firewall_snapshot() -> dict:
    """Read the firewall once per process. A failed read stays unknown."""
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    try:
        _CACHE = collect_firewall_snapshot()
    except Exception as exc:
        logging.debug("firewall snapshot failed", exc_info=True)
        _CACHE = {
            "firewall": "unknown",
            "profiles": {},
            "active_profiles": [],
            "rules": None,
            "source": "",
            "error": str(exc),
        }
    return _CACHE
