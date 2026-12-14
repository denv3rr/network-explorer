import json
from datetime import date

from baseline import (
    _WINDOWS_SCRIPT,
    normalize_windows_baseline,
    parse_autologin_user,
    parse_filevault,
    parse_getent_passwd,
    parse_guest_enabled,
    parse_localgroup_members,
    parse_mokutil,
    parse_net_accounts,
    parse_passwd_status,
    parse_sshd_config,
    parse_wlan_interfaces,
    parse_winhttp_proxy,
    select_login_accounts,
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
    assert "NEX-OS-AUTOLOGON" not in ids
    assert "NEX-OS-SMB1" not in ids


def _finding_map(record):
    findings = build_findings([{"module": "os", "result": {"data": {"firewall": "active", "baseline": record}}}])
    return {item["id"]: item for item in findings}


def test_sign_in_posture_findings_and_no_saved_secret():
    assert "DefaultPassword" not in _WINDOWS_SCRIPT
    assert "ConvertTo-SecureString" not in _WINDOWS_SCRIPT
    record = normalize_windows_baseline(
        {
            "autologon": {"enabled": True, "user": "Ada", "DefaultPassword": "saved-secret"},
            "uac": {"enable_lua": 0, "consent": 0},
            "smb": {"EnableSMB1Protocol": True, "RequireSecuritySignature": True},
            "local_users": [
                {
                    "name": "Guest",
                    "enabled": True,
                    "password_required": False,
                    "password_never_expires": True,
                    "Password": "saved-secret",
                },
                {"name": "Ada", "enabled": True, "password_required": True, "password_never_expires": True},
                {"name": "Old", "enabled": False, "password_required": False, "password_never_expires": True},
            ],
        }
    )
    assert "saved-secret" not in json.dumps(record)
    assert record["autologon"] == {"enabled": True, "user": "Ada"}
    assert "Automatic sign-in: on (Ada)" in record["lines"]
    assert "User Account Control: off" in record["lines"]
    by_id = _finding_map(record)
    assert by_id["NEX-OS-AUTOLOGON"]["severity"] == "high"
    assert by_id["NEX-OS-AUTOLOGON"]["subject"] == "Ada"
    assert "saved-secret" not in json.dumps(by_id)
    assert by_id["NEX-OS-UAC"]["severity"] == "high"
    assert "NEX-OS-UAC-PROMPT" not in by_id
    assert by_id["NEX-OS-SMB1"]["severity"] == "high"
    assert by_id["NEX-OS-GUEST"]["subject"] == "Guest"
    assert by_id["NEX-OS-PASSWORD-OPTIONAL"]["subject"] == "Guest"
    assert by_id["NEX-OS-PASSWORD-NEVER"]["subject"] == "Ada"
    subjects = {item["subject"] for item in build_findings([{"module": "os", "result": {"data": {"baseline": record}}}]) if item["id"] == "NEX-OS-PASSWORD-NEVER"}
    assert "Old" not in subjects


def test_uac_silent_prompt_is_separate_from_uac_off():
    record = normalize_windows_baseline({"uac": {"enable_lua": 1, "consent": 0}, "autologon": {"enabled": False}})
    by_id = _finding_map(record)
    assert by_id["NEX-OS-UAC-PROMPT"]["severity"] == "medium"
    assert "NEX-OS-UAC" not in by_id
    assert "NEX-OS-AUTOLOGON" not in by_id
    assert "Automatic sign-in: off" in record["lines"]


def test_sshd_and_login_account_parsers():
    text = """
# PermitRootLogin yes
PermitRootLogin no
PermitEmptyPasswords "yes"
PermitRootLogin yes
Match User demo
PermitRootLogin yes
"""
    parsed = parse_sshd_config(text)
    assert parsed["permit_root"] == "no"
    assert parsed["empty_passwords"] == "yes"
    assert parse_sshd_config("") == {"permit_root": "unknown", "empty_passwords": "unknown"}
    status = parse_passwd_status(
        "\n".join(
            [
                "root NP 01/01/2020 0 99999 7 -1",
                "ada NP 01/01/2020 0 99999 7 -1",
                "guest NP 01/01/2020 0 99999 7 -1",
                "bin LK 01/01/2020 0 99999 7 -1",
            ]
        )
    )
    passwd = "\n".join(
        [
            "root:x:0:0:root:/root:/bin/bash",
            "ada:x:1000:1000:Ada:/home/ada:/bin/bash",
            "guest:x:65534:65534:guest:/nonexistent:/usr/sbin/nologin",
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
        ]
    )
    assert parse_getent_passwd(passwd)["ada"] == 1000
    selected = select_login_accounts(status, passwd)
    assert [item["name"] for item in selected] == ["root", "ada"]
    assert "/home/ada" not in json.dumps(selected)
    record = {
        "local_accounts": selected,
        "ssh": {"permit_root": "yes", "empty_passwords": "yes"},
    }
    by_id = _finding_map(record)
    assert by_id["NEX-OS-SSH-ROOT"]["severity"] == "medium"
    assert by_id["NEX-OS-SSH-EMPTY"]["severity"] == "high"
    assert {item["subject"] for item in build_findings([{"module": "os", "result": {"data": {"baseline": record}}}]) if item["id"] == "NEX-OS-PASSWORD-OPTIONAL"} == {"root", "ada"}


def test_macos_sign_in_parsers():
    assert parse_autologin_user("") is None
    assert parse_autologin_user("The domain/default pair of (k, k) does not contain autoLoginUser") == ""
    assert parse_autologin_user("Ada") == "Ada"
    assert parse_autologin_user("/Users/Ada") == ""
    assert parse_guest_enabled("1") is True
    assert parse_guest_enabled("0") is False
    assert parse_guest_enabled("does not exist") is None
