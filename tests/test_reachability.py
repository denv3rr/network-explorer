from reachability import annotate_listeners, judge_reachability, parse_netsh_inbound_rules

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


def test_annotate_writes_the_judgment_onto_the_row():
    rows = annotate_listeners([_row(445, "local")], {"firewall": "active", "rules": []})
    assert rows[0]["reachability"]["state"] == "local"
