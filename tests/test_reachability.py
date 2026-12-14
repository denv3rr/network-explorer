from reachability import annotate_listeners, inbound_rules_from_text, judge_reachability, parse_netsh_inbound_rules

NETSH = """
Rule Name:                            File and Printer Sharing (SMB-In)
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private
Protocol:                             TCP
LocalPort:                            445
Action:                               Allow

Rule Name:                            Core Networking Diagnostics
Enabled:                              Yes
Direction:                            In
Profiles:                             Any
Protocol:                             TCP
LocalPort:                            Any
Action:                               Allow

Rule Name:                            Block Remote Desktop
Enabled:                              Yes
Direction:                            In
Profiles:                             Public
Protocol:                             TCP
LocalPort:                            3389
Action:                               Block

Rule Name:                            Remote Desktop
Enabled:                              Yes
Direction:                            In
Profiles:                             Private
Protocol:                             TCP
LocalPort:                            3389
Action:                               Allow
"""


def test_netsh_rules_keep_port_filters_and_ignore_any():
    rules = parse_netsh_inbound_rules(NETSH)
    assert len(rules) == 4
    assert rules[0]["local_port"] == "445"
    assert rules[0]["action"] == "Allow"


def _row(port, exposure="all"):
    return {"protocol": "tcp", "port": port, "exposure": exposure, "address": "0.0.0.0"}


def test_reachability_states():
    rules = parse_netsh_inbound_rules(NETSH)
    assert judge_reachability(_row(445, "local"), {"firewall": "inactive"})["state"] == "local"
    assert judge_reachability(_row(445), {"firewall": "inactive", "rules": rules})["state"] == "not-enforcing"
    allowed = judge_reachability(
        _row(445),
        {"firewall": "active", "rules": rules, "active_profiles": ["Private"]},
    )
    assert allowed["state"] == "allowed"
    assert "SMB-In" in allowed["detail"]
    # An allow rule for every port does not count as permission for 8443.
    unnamed = judge_reachability(
        _row(8443),
        {"firewall": "active", "rules": rules, "active_profiles": ["Private"]},
    )
    assert unnamed["state"] == "no-allow-rule"
    mixed = judge_reachability(
        _row(3389),
        {"firewall": "active", "rules": rules, "active_profiles": ["Private", "Public"]},
    )
    assert mixed["state"] == "mixed"
    assert judge_reachability(_row(445), {"firewall": "active", "rules": None})["state"] == "unknown"
    partial = judge_reachability(_row(445), {"firewall": "partial", "profiles": {"Private": "on"}, "rules": rules})
    assert partial["state"] == "unknown"
    noted = judge_reachability(
        _row(445),
        {"firewall": "active", "rules": None, "note": "application firewall"},
    )
    assert noted["detail"] == "application firewall"


def test_a_missing_active_profile_does_not_invent_a_match():
    rules = parse_netsh_inbound_rules(NETSH)
    smb = judge_reachability(_row(445), {"firewall": "active", "rules": rules, "active_profiles": []})
    assert smb["state"] == "unknown"
    desktop = judge_reachability(_row(3389), {"firewall": "active", "rules": rules})
    assert desktop["state"] == "unknown"


def test_ufw_colon_range_is_a_real_port_span():
    rules = [
        {
            "name": "ufw 8000:8010/tcp",
            "enabled": "Yes",
            "direction": "In",
            "profiles": "Any",
            "protocol": "TCP",
            "local_port": "8000:8010",
            "action": "Allow",
        }
    ]
    snapshot = {"firewall": "active", "rules": rules, "active_profiles": []}
    assert judge_reachability(_row(8005), snapshot)["state"] == "allowed"
    assert judge_reachability(_row(80), snapshot)["state"] == "no-allow-rule"


def test_a_failed_rule_listing_stays_unknown():
    assert inbound_rules_from_text("") is None
    assert inbound_rules_from_text("The requested operation requires elevation.") is None
    assert inbound_rules_from_text("Ok.") is None
    assert inbound_rules_from_text("No rules match the specified criteria.\nOk.") == []
    assert inbound_rules_from_text(NETSH)[0]["local_port"] == "445"


def test_annotate_writes_the_judgment_onto_the_row():
    rows = annotate_listeners([_row(445, "local")], {"firewall": "active", "rules": []})
    assert rows[0]["reachability"]["state"] == "local"
