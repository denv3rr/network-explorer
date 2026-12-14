from listeners import (
    classify_exposure,
    listener_matches,
    listeners_for_target,
    parse_netstat_ano,
    parse_ss,
    parse_tasklist_csv,
)


NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1452
  TCP    127.0.0.1:445          0.0.0.0:0              LISTENING       4
  TCP    192.168.10.20:5040     0.0.0.0:0              LISTENING       8
  TCP    [::]:135               [::]:0                 LISTENING       1452
  UDP    0.0.0.0:137            *:*                                    4
  TCP    10.0.0.5:443           1.1.1.1:50000          ESTABLISHED     9
"""


def test_netstat_keeps_listeners_and_bind_addresses():
    rows = parse_netstat_ano(NETSTAT)
    by_key = {(row["address"], row["port"], row["protocol"]) for row in rows}
    assert ("0.0.0.0", 135, "tcp") in by_key
    assert ("127.0.0.1", 445, "tcp") in by_key
    assert ("::", 135, "tcp") in by_key
    assert ("0.0.0.0", 137, "udp") in by_key
    assert ("10.0.0.5", 443, "tcp") not in by_key
    exposures = {(row["address"], row["exposure"]) for row in rows}
    assert ("127.0.0.1", "local") in exposures
    assert ("0.0.0.0", "all") in exposures
    assert ("192.168.10.20", "lan") in exposures


def test_tasklist_and_ss_parsers():
    mapping = parse_tasklist_csv('"System","4","Services","0","120 K"\n"svchost.exe","1452","Services","0","10 K"\n')
    assert mapping[4] == "System"
    assert mapping[1452] == "svchost.exe"
    text = 'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:(("sshd",pid=9,fd=3))\n'
    rows = parse_ss(text)
    assert rows[0]["port"] == 22
    assert rows[0]["process"] == "sshd"
    assert rows[0]["exposure"] == "local"


def test_ipv4_target_does_not_inherit_loopback_or_ipv6_sockets():
    rows = parse_netstat_ano(NETSTAT)
    matched = listeners_for_target(rows, "192.168.10.20", {135, 445, 5040})
    ports = {row["port"] for row in matched}
    assert 135 in ports
    assert 5040 in ports
    assert 445 not in ports
    assert listener_matches("::", "192.168.10.20") is False
    assert classify_exposure("::1") == "local"
