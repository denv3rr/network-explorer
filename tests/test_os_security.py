from os_security import (
    apply_defender_status,
    parse_av_json,
    parse_firewall_json,
    parse_firewalld_state,
    parse_iptables,
    parse_macos_firewall,
    parse_netsh_firewall,
    parse_ufw_status,
)


def test_netsh_firewall_detects_a_partial_posture():
    text = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Private Profile Settings:
State                                 OFF
Public Profile Settings:
State                                 ON
"""
    parsed = parse_netsh_firewall(text)
    assert parsed["firewall"] == "partial"
    assert parsed["profiles"] == {"Domain": "on", "Private": "off", "Public": "on"}


def test_firewall_json_booleans():
    parsed = parse_firewall_json(
        [
            {"Name": "Domain", "Enabled": True},
            {"Name": "Private", "Enabled": True},
            {"Name": "Public", "Enabled": False},
        ]
    )
    assert parsed["firewall"] == "partial"
    assert parsed["profiles"]["Public"] == "off"


def test_linux_and_macos_firewall_parsers():
    assert parse_ufw_status("Status: inactive") == "inactive"
    assert parse_ufw_status("Status: active\nTo Action From") == "active"
    assert parse_firewalld_state("running") == "active"
    assert parse_firewalld_state("not running") == "inactive"
    assert parse_macos_firewall("Firewall is disabled. (State = 0)") == "inactive"
    assert parse_macos_firewall("Firewall is enabled. (State = 1)") == "active"


def test_iptables_permission_error_is_unknown():
    assert parse_iptables("Fatal: can't open lock file: Permission denied") == "unknown"
    empty = "Chain INPUT (policy ACCEPT)\ntarget prot opt source destination\n"
    assert parse_iptables(empty) == "inactive"
    assert parse_iptables(empty + "ACCEPT tcp -- anywhere anywhere tcp dpt:ssh\n") == "active"


def test_av_json_names():
    assert parse_av_json({"displayName": "Windows Defender"}) == ["Windows Defender"]
    assert parse_av_json([{"displayName": "A"}, {"displayName": "B"}]) == ["A", "B"]


def test_defender_realtime_is_recorded_without_replacing_another_product():
    status = {
        "antivirus": "detected",
        "antivirus_products": ["Windows Defender", "F-Secure Security Suite"],
        "details": [],
    }
    apply_defender_status(status, {"AntivirusEnabled": True, "RealTimeProtectionEnabled": False})
    assert status["defender_realtime"] == "off"
    assert status["antivirus"] == "detected"
    assert "Microsoft Defender real-time protection is off." in status["details"]
    assert status["antivirus_products"] == ["Windows Defender", "F-Secure Security Suite"]
