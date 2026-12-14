import network_scanner
from network_scanner import group_interfaces


def test_detect_connection_type():
    assert network_scanner._detect_connection_type("Wi-Fi") == "Wi-Fi"
    assert network_scanner._detect_connection_type("wlan0") == "Wi-Fi"
    assert network_scanner._detect_connection_type("wlp2s0") == "Wi-Fi"
    assert network_scanner._detect_connection_type("Ethernet") == "Wired"
    assert network_scanner._detect_connection_type("enp0s3") == "Wired"
    assert network_scanner._detect_connection_type("Local Area Connection") == "Wired"
    assert network_scanner._detect_connection_type("tap0") == "VPN/Tunnel"
    assert network_scanner._detect_connection_type("OpenVPN") == "VPN/Tunnel"
    assert network_scanner._detect_connection_type("Example 2.5GbE Controller") == "Wired"
    assert network_scanner._detect_connection_type("Sample PCIe GbE Adapter") == "Wired"
    assert network_scanner._detect_connection_type("Bluetooth Device (Personal Area Network)") == "Bluetooth"
    assert network_scanner._detect_connection_type("Loopback Pseudo-Interface 1") == "Loopback"
    assert network_scanner._detect_connection_type("lo0") == "Loopback"
    assert network_scanner._detect_connection_type("unknown0") == "Unknown"


def test_interface_list_formats_ipv6_and_skips_apipa(monkeypatch):
    class Address:
        def __init__(self, ip, prefix, ipv6=False):
            self.ip = ip
            self.network_prefix = prefix
            self.is_IPv6 = ipv6
            self.is_IPv4 = not ipv6

    class Adapter:
        def __init__(self, name, ips):
            self.nice_name = name
            self.name = name
            self.ips = ips

    adapters = [
        Adapter(
            "Example 2.5GbE Controller",
            [
                Address("192.168.10.20", 24),
                Address(("fe80::1", 0, 12), 64, True),
                Address("169.254.22.8", 16),
            ],
        )
    ]
    monkeypatch.setattr(network_scanner.ifaddr, "get_adapters", lambda: adapters)
    rows = network_scanner._list_interfaces()
    assert [row["ip"] for row in rows] == ["192.168.10.20", "fe80::1"]
    assert rows[0]["type"] == "Wired"
    assert rows[0]["family"] == "IPv4"
    assert rows[1]["family"] == "IPv6"
    assert rows[1]["ip"].startswith("fe80::")


def test_interfaces_group_by_adapter():
    groups = group_interfaces(
        [
            {"name": "Ethernet", "ip": "192.168.10.20", "prefix": 24, "family": "IPv4", "type": "Wired"},
            {"name": "Ethernet", "ip": "fe80::1", "prefix": 64, "family": "IPv6", "type": "Wired"},
        ]
    )
    assert len(groups) == 1
    assert groups[0]["type"] == "Wired"
    assert groups[0]["addresses"][0]["address"] == "192.168.10.20/24"
