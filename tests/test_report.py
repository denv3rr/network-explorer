from console import Palette, findings_block, wrap_text
from report import build_findings, decide_exit_code, posture_level, render_markdown


def test_inactive_is_not_treated_as_healthy():
    assert posture_level("inactive") == "bad"
    assert posture_level("inactive/warning") == "bad"
    assert posture_level("not_found") == "bad"
    assert posture_level("active") == "ok"
    assert posture_level("detected") == "ok"
    assert posture_level("partial") == "warn"


def test_findings_cover_firewall_and_risky_ports_only():
    findings = build_findings(
        [
            {"module": "os", "result": {"data": {"firewall": "inactive", "antivirus": "not_found"}}},
            {
                "module": "ports",
                "result": {"127.0.0.1": {"open_ports": {23: True, 22: True}, "protocol": "tcp"}},
            },
            {"module": "wifi", "result": {"networks": [{"ssid": "Cafe", "auth": "Open"}]}},
        ]
    )
    titles = " ".join(item["title"] for item in findings)
    assert "firewall" in titles.lower()
    assert "TCP/23" in titles
    assert "TCP/22" not in titles
    assert "Cafe" in titles
    assert findings[0]["severity"] == "high"


def test_defender_realtime_off_is_a_finding():
    shared = build_findings(
        [
            {
                "module": "os",
                "result": {
                    "data": {
                        "firewall": "active",
                        "antivirus": "detected",
                        "antivirus_products": ["Windows Defender", "F-Secure Security Suite"],
                        "defender_realtime": "off",
                    }
                },
            }
        ]
    )
    assert len(shared) == 1
    assert shared[0]["severity"] == "medium"
    assert "real-time" in shared[0]["title"].lower()

    alone = build_findings(
        [
            {
                "module": "os",
                "result": {
                    "data": {
                        "firewall": "active",
                        "antivirus": "detected",
                        "antivirus_products": ["Windows Defender"],
                        "defender_realtime": "off",
                    }
                },
            }
        ]
    )
    assert alone[0]["severity"] == "high"

    protected = build_findings(
        [
            {
                "module": "os",
                "result": {
                    "data": {
                        "firewall": "active",
                        "antivirus": "detected",
                        "defender_realtime": "on",
                    }
                },
            }
        ]
    )
    assert protected == []


def test_listener_inventory_is_not_repeated_by_the_local_port_scan():
    listener = {
        "protocol": "tcp",
        "address": "0.0.0.0",
        "port": 445,
        "pid": 4,
        "process": "System",
        "exposure": "all",
    }
    findings = build_findings(
        [
            {
                "module": "listeners",
                "status": "ok",
                "result": {"status": "ok", "host": "lab", "listeners": [listener]},
            },
            {
                "module": "ports",
                "status": "ok",
                "result": {
                    "10.0.0.8": {
                        "method": "socket-table",
                        "protocol": "tcp",
                        "open_ports": {445: "System"},
                        "listeners": [listener],
                    },
                    "10.0.0.9": {"method": "connect", "protocol": "tcp", "open_ports": {23: True}},
                },
            },
        ]
    )
    listeners = [item for item in findings if item["id"] == "NEX-LISTEN-445"]
    assert len(listeners) == 1
    assert listeners[0]["subject"] == "lab"
    assert any(item["id"] == "NEX-PORT-23" for item in findings)


def test_socket_table_findings_remain_when_the_inventory_failed():
    listener = {
        "protocol": "tcp",
        "address": "0.0.0.0",
        "port": 445,
        "pid": 4,
        "process": "System",
        "exposure": "all",
    }
    findings = build_findings(
        [
            {"module": "listeners", "status": "error", "error": "netstat failed", "result": {"error": "netstat failed"}},
            {
                "module": "ports",
                "status": "ok",
                "result": {
                    "10.0.0.8": {
                        "method": "socket-table",
                        "protocol": "tcp",
                        "open_ports": {445: "System"},
                        "listeners": [listener],
                    }
                },
            },
        ]
    )
    assert any(item["id"] == "NEX-LISTEN-445" for item in findings)


def test_unlisted_listener_beyond_loopback_is_visible():
    findings = build_findings(
        [
            {
                "module": "listeners",
                "result": {
                    "host": "lab",
                    "listeners": [
                        {"protocol": "tcp", "address": "0.0.0.0", "port": 8443, "pid": 9, "process": "app", "exposure": "all"},
                        {"protocol": "tcp", "address": "127.0.0.1", "port": 8443, "pid": 9, "process": "app", "exposure": "local"},
                    ],
                },
            }
        ]
    )
    assert len(findings) == 1
    assert findings[0]["id"] == "NEX-LISTEN-8443"
    assert findings[0]["severity"] == "info"
    assert findings[0]["subject"] == "lab"


def test_dns_resolvers_become_findings():
    findings = build_findings(
        [
            {
                "module": "os",
                "result": {
                    "data": {
                        "firewall": "active",
                        "baseline": {
                            "dns": [
                                {
                                    "interface": "Ethernet",
                                    "servers": ["192.168.1.1", "1.1.1.1", "100.64.0.1", "dns.google"],
                                },
                            ]
                        },
                    }
                },
            }
        ]
    )
    by_id = {item["id"]: item for item in findings}
    assert "1.1.1.1" in by_id["NEX-OS-DNS"]["detail"]
    assert "192.168.1.1" in by_id["NEX-OS-DNS"]["detail"]
    assert by_id["NEX-OS-DNS-PUBLIC"]["severity"] == "low"
    assert "1.1.1.1" in by_id["NEX-OS-DNS-PUBLIC"]["detail"]
    assert "100.64.0.1" not in by_id["NEX-OS-DNS-PUBLIC"]["detail"]
    assert "dns.google" not in by_id["NEX-OS-DNS-PUBLIC"]["detail"]


def test_unavailable_bluetooth_is_not_a_failed_check():
    findings = build_findings(
        [
            {
                "module": "bluetooth",
                "status": "unavailable",
                "result": {
                    "status": "unavailable",
                    "error": "backend_unavailable",
                    "note": "Bluetooth needs a WinRT build for Python 3.15.",
                },
            }
        ]
    )
    assert findings[0]["severity"] == "info"
    assert "failed" not in findings[0]["title"].lower()
    assert "WinRT" in findings[0]["detail"]


def test_markdown_keeps_defensive_results_and_omits_active_paths():
    text = render_markdown(
        {
            "version": "2.0.0",
            "generated": "2026-01-01T00:00:00Z",
            "findings": [{"severity": "low", "title": "Cookie flags are missing", "detail": "SameSite"}],
            "modules": [],
            "outbound": {
                "webdns": {
                    "web": {"target": "https://example.com"},
                    "active_paths": [{"url": "https://example.com/.env", "status": 200}],
                }
            },
        }
    )
    assert "Findings" in text
    assert "example.com" in text
    assert ".env" not in text


def test_a_host_named_inventory_does_not_hide_other_ports():
    findings = build_findings(
        [
            {
                "module": "ports",
                "result": {
                    "inventory": {"method": "connect", "protocol": "tcp", "open_ports": {23: True}},
                    "10.0.0.9": {"method": "connect", "protocol": "tcp", "open_ports": {21: True}},
                },
            }
        ]
    )
    ids = {item["id"] for item in findings}
    assert "NEX-PORT-23" in ids
    assert "NEX-PORT-21" in ids


def test_mixed_listener_uses_the_network_binding():
    findings = build_findings(
        [
            {
                "module": "listeners",
                "result": {
                    "host": "lab",
                    "listeners": [
                        {
                            "protocol": "tcp",
                            "address": "127.0.0.1",
                            "port": 445,
                            "exposure": "local",
                            "reachability": {
                                "state": "local",
                                "detail": "Other computers do not reach this socket.",
                            },
                        },
                        {
                            "protocol": "tcp",
                            "address": "0.0.0.0",
                            "port": 445,
                            "exposure": "all",
                            "reachability": {
                                "state": "no-allow-rule",
                                "detail": "No inbound allow rule names this port.",
                            },
                        },
                    ],
                },
            }
        ]
    )
    assert len(findings) == 1
    assert "No inbound allow rule" in findings[0]["detail"]
    assert "do not reach" not in findings[0]["detail"]


def test_firewall_finding_says_what_to_do_and_the_line_is_kept_whole():
    findings = build_findings([{"module": "os", "result": {"data": {"firewall": "inactive"}}}])
    firewall = next(item for item in findings if item["id"] == "NEX-OS-FW-OFF")
    assert "Windows Security" in firewall["action"]
    lines = wrap_text(firewall["action"], 24)
    assert " ".join(lines) == firewall["action"]
    block = findings_block([firewall], Palette(enabled=False))
    assert "Do this:" in block
    assert "Windows Security" in " ".join(block.split())


def test_suppressed_finding_hides_the_action_in_markdown():
    text = render_markdown(
        {
            "findings": [
                {
                    "severity": "high",
                    "title": "Firewall is off",
                    "detail": "off",
                    "action": "Turn it on",
                    "suppressed": True,
                }
            ]
        }
    )
    assert "Do this" not in text


def test_exit_codes():
    assert decide_exit_code(strict=False, findings=[], write_failed=False) == 0
    assert decide_exit_code(strict=False, findings=[{"severity": "high"}], write_failed=False) == 0
    assert decide_exit_code(strict=True, findings=[{"severity": "high"}], write_failed=False) == 1
    assert decide_exit_code(strict=False, findings=[], write_failed=True) == 1
    assert decide_exit_code(strict=False, findings=[], write_failed=False, module_failed=True) == 1
    assert decide_exit_code(strict=False, findings=[], write_failed=False, usage=True) == 2
