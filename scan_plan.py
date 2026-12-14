"""Decide what a port scan will do before any packets are sent."""

from typing import Optional

from netutil import default_worker_count, parse_port_spec

TOP = "__TOP__"


def resolve_port_scan(
    args,
    *,
    auto_mode: bool,
    interactive: bool,
    menu_choice: Optional[str] = None,
) -> dict:
    """Return a port-scan plan.

    Explicit port lists win over the profile. Interactive menu choices apply
    only when the user did not pass an explicit list.
    """
    profile = getattr(args, "profile", None) or "safe"
    if profile not in ("safe", "normal", "aggressive"):
        raise ValueError(f"Unknown profile: {profile}")

    workers = default_worker_count()
    plan = {
        "scan_type": "top",
        "protocol": "tcp",
        "no_banner": True,
        "timeout": 0.30,
        "workers": min(workers, 64),
        "rate_limit": 200.0,
        "banner_probe": "http",
        "port_spec": None,
        "discover_neighbors": bool(getattr(args, "discover", False)),
        "progress": not bool(getattr(args, "silent", False)),
    }

    if profile == "normal":
        plan.update(
            scan_type="top",
            no_banner=False,
            timeout=0.30,
            workers=workers,
            rate_limit=400.0,
            banner_probe="http",
            port_spec=None,
        )
    elif profile == "aggressive":
        plan.update(
            scan_type="connect",
            no_banner=False,
            timeout=0.50,
            workers=min(workers * 2, 256),
            rate_limit=None,
            banner_probe="all",
            port_spec="1-1024",
        )

    if getattr(args, "fast", False):
        plan.update(
            scan_type="top",
            no_banner=True,
            banner_probe="http",
            port_spec=None,
            timeout=0.15,
            workers=workers,
        )

    protocol = getattr(args, "protocol", None)
    if protocol:
        plan["protocol"] = str(protocol).lower()
    if plan["protocol"] not in ("tcp", "udp"):
        raise ValueError("Protocol must be tcp or udp.")

    if getattr(args, "timeout", None) is not None:
        plan["timeout"] = float(args.timeout)
    if getattr(args, "workers", None) is not None:
        plan["workers"] = int(args.workers)
    if getattr(args, "rate", None) is not None:
        rate = float(args.rate)
        plan["rate_limit"] = None if rate <= 0 else rate
    if getattr(args, "no_banner", False):
        plan["no_banner"] = True

    ports_arg = getattr(args, "ports", None)
    explicit = bool(ports_arg) and ports_arg != TOP
    if explicit:
        plan["port_spec"] = str(ports_arg)
        plan["scan_type"] = "range"
    elif plan["scan_type"] != "connect":
        plan["port_spec"] = None

    if interactive and not auto_mode and menu_choice and not explicit:
        if menu_choice == "2":
            plan["scan_type"] = "connect"
            plan["protocol"] = "tcp"
            plan["port_spec"] = "1-1024"
        elif menu_choice == "3":
            plan["scan_type"] = "top"
            plan["protocol"] = "udp"
            plan["port_spec"] = None
        else:
            plan["scan_type"] = "top"
            plan["protocol"] = "tcp"
            plan["port_spec"] = None

    plan["timeout"] = min(60.0, max(0.05, float(plan["timeout"])))
    plan["workers"] = min(256, max(1, int(plan["workers"])))
    if plan["rate_limit"] is not None:
        plan["rate_limit"] = min(5000.0, max(0.1, float(plan["rate_limit"])))

    if plan["scan_type"] in ("range", "connect") and plan.get("port_spec"):
        parse_port_spec(plan["port_spec"])
    elif plan["scan_type"] == "range":
        raise ValueError("A port range scan needs a port list.")
    return plan
