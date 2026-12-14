import pytest

import port_scanner


def test_scan_ports_tcp_open(monkeypatch):
    def fake_connect(ip, ports, timeout, rate_limit=None, stop_flag=None, on_progress=None, batch_size=None):
        return [port for port in ports if port == 22]

    monkeypatch.setattr(port_scanner, "host_is_local", lambda ip: False)
    monkeypatch.setattr(port_scanner, "connect_tcp_ports", fake_connect)
    res = port_scanner.scan_ports(
        "1.2.3.4",
        20,
        23,
        scan_type="connect",
        protocol="tcp",
        no_banner=True,
        workers=4,
        progress=False,
    )
    assert 22 in res["open_ports"]
    assert res["method"] == "connect"


def test_scan_ports_udp_no_response(monkeypatch):
    def fake_scan(ip, port, timeout):
        return None

    monkeypatch.setattr(port_scanner, "_scan_one_udp", fake_scan)
    res = port_scanner.scan_ports(
        "1.2.3.4",
        1,
        5,
        scan_type="connect",
        protocol="udp",
        no_banner=True,
        workers=4,
    )
    assert res["protocol"] == "udp"
    assert res["udp_no_response"] == [1, 2, 3, 4, 5]


def test_range_scan_uses_the_explicit_spec(monkeypatch):
    seen = []

    def fake_connect(ip, ports, timeout, rate_limit=None, stop_flag=None, on_progress=None, batch_size=None):
        seen.extend(ports)
        return []

    monkeypatch.setattr(port_scanner, "host_is_local", lambda ip: False)
    monkeypatch.setattr(port_scanner, "connect_tcp_ports", fake_connect)
    port_scanner.scan_ports(
        "1.2.3.4",
        1,
        9,
        scan_type="range",
        port_spec="2,4-5",
        protocol="tcp",
        no_banner=True,
        workers=2,
        progress=False,
    )
    assert sorted(seen) == [2, 4, 5]


def test_default_target_is_this_computer(monkeypatch):
    monkeypatch.setattr(port_scanner, "local_ipv4", lambda: "10.1.1.5")
    monkeypatch.setattr(
        port_scanner,
        "get_network_devices",
        lambda *args, **kwargs: {"IPv4": ["10.9.9.9"], "IPv6": []},
    )
    seen = []

    def fake_scan(ip, *args, **kwargs):
        seen.append(ip)
        return {"ip": ip, "open_ports": {}, "duration": 0.0, "protocol": "tcp"}

    monkeypatch.setattr(port_scanner, "scan_ports", fake_scan)
    result = port_scanner.run_port_scan(show_table=False, progress=False)
    assert list(result) == ["10.1.1.5"]
    assert seen == ["10.1.1.5"]


def test_explicit_loopback_is_not_dropped(monkeypatch):
    def fake_scan(ip, *args, **kwargs):
        return {"ip": ip, "open_ports": {22: True}, "duration": 0.1, "protocol": "tcp"}

    monkeypatch.setattr(port_scanner, "scan_ports", fake_scan)
    result = port_scanner.run_port_scan(target_hosts=["127.0.0.1"], show_table=False, progress=False)
    assert 22 in result["127.0.0.1"]["open_ports"]


def test_ipv6_target_is_reported_instead_of_raising():
    result = port_scanner.run_port_scan(target_hosts=["::1"], show_table=False, progress=False)
    assert "IPv6" in result["::1"]["error"]


def test_connect_batches_wait_between_starts(monkeypatch):
    calls = []
    sleeps = []

    def fake_batch(ip, ports, timeout):
        calls.append(list(ports))
        return []

    monkeypatch.setattr(port_scanner, "_connect_batch", fake_batch)
    monkeypatch.setattr(port_scanner.time, "sleep", lambda seconds: sleeps.append(seconds))
    found = port_scanner.connect_tcp_ports(
        "1.2.3.4", list(range(1, 9)), 0.05, rate_limit=4, batch_size=4
    )
    assert found == []
    assert calls == [[1, 2, 3, 4], [5, 6, 7, 8]]
    assert len(sleeps) == 1
    assert sleeps[0] == pytest.approx(1.0, abs=0.05)


def test_nonblocking_connect_finds_only_the_open_port():
    server = port_scanner.socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    closed = port - 1 if port > 1 else port + 1
    try:
        found = port_scanner.connect_tcp_ports("127.0.0.1", [port, closed], 0.4, batch_size=8)
    finally:
        server.close()
    assert port in found
    assert closed not in found


def test_banner_strips_control_characters(monkeypatch):
    class Sock:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def settimeout(self, timeout):
            pass

        def connect(self, addr):
            pass

        def send(self, data):
            pass

        def recv(self, count):
            return b"HTTP/1.0 200 OK\r\n\x1b[31mX"

    monkeypatch.setattr(port_scanner.socket, "socket", lambda *args, **kwargs: Sock())
    text = port_scanner._banner("127.0.0.1", 80, probe="http")
    assert "\x1b" not in text
    assert "HTTP/1.0 200 OK" in text
