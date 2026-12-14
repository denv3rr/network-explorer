from datetime import date

from baseline import (
    normalize_windows_baseline,
    parse_filevault,
    parse_localgroup_members,
    parse_mokutil,
    parse_net_accounts,
    parse_wlan_interfaces,
    parse_winhttp_proxy,
    update_is_stale,
)
from report import build_findings


ACCOUNTS = """
Minimum password length:                              0
Maximum password age (days):                          42
Lockout threshold:                                    Never
"""

ADMINS = """
Members

-------------------------------------------------------------------------------
Administrator
Guest
The command completed successfully.
"""

WIFI = """
    State                  : connected
    SSID                   : Cafe
    Authentication         : Open
"""


def test_account_and_wifi_parsers():
    assert parse_net_accounts(ACCOUNTS)["minimum_length"] == 0
    assert parse_net_accounts(ACCOUNTS)["lockout_threshold"].lower() == "never"
    assert parse_localgroup_members(ADMINS) == ["Administrator", "Guest"]
    wifi = parse_wlan_interfaces(WIFI)
    assert wifi["ssid"] == "Cafe"
    assert wifi["auth"] == "Open"
    assert parse_winhttp_proxy("Direct access (no proxy server).")["enabled"] is False
    assert parse_filevault("FileVault is On.") == "on"
    assert parse_mokutil("SecureBoot disabled") == "off"
    assert update_is_stale("2020-01-01", today=date(2026, 10, 15)) is True
    assert update_is_stale("2026-10-01", today=date(2026, 10, 15)) is False


def test_windows_baseline_findings_use_stable_ids():
    record = normalize_windows_baseline(
        {
            "secure_boot": False,
            "bitlocker": [{"mount": "C:", "protection": "Off"}],
            "accounts": ACCOUNTS,
            "admins": ADMINS,
            "smb": {"RequireSecuritySignature": False},
            "rdp": {"enabled": True, "nla": False},
            "hotfix": {"id": "KB1", "installed": "2020-01-01"},
            "proxy": "Direct access (no proxy server).",
            "wifi": WIFI,
        }
    )
    findings = build_findings([{"module": "os", "result": {"data": {"firewall": "active", "baseline": record}}}])
    ids = {item["id"] for item in findings}
    assert "NEX-OS-SECUREBOOT" in ids
    assert "NEX-OS-BITLOCKER" in ids
    assert "NEX-OS-PASSWORD" in ids
    assert "NEX-OS-ADMIN-GUEST" in ids
    assert "NEX-OS-SMB-SIGNING" in ids
    assert "NEX-OS-RDP-NLA" in ids
    assert "NEX-OS-UPDATES" in ids
    assert "NEX-WIFI-CURRENT" in ids
    assert "NEX-OS-RDP" not in ids
