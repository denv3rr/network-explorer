import json
from pathlib import Path

import network_scanner
from netutil import (
    __version__,
    is_discovery_junk,
    is_global_ip,
    is_nonpublic_ip,
    parse_default_gateway,
    parse_host_list,
    parse_neighbor_table,
    parse_port_spec,
)


def test_version_is_published_in_pyproject():
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert f'version = "{__version__}"' in text


def test_port_spec_accepts_lists_and_ranges():
    assert parse_port_spec("80") == [80]
    assert parse_port_spec("22,80,443") == [22, 80, 443]
    assert parse_port_spec("2,4-6") == [2, 4, 5, 6]


def test_port_spec_rejects_bad_input():
    for spec in ("", "0", "70000", "10-5", "abc"):
        try:
            parse_port_spec(spec)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {spec!r}")


def test_shared_and_unparsed_addresses_are_not_public():
    assert is_global_ip("8.8.8.8") is True
    assert is_global_ip("1.1.1.1") is True
    assert is_global_ip("192.168.1.1") is False
    assert is_global_ip("100.64.0.1") is False
    assert is_global_ip("dns.google") is False
    assert is_nonpublic_ip("100.64.0.1") is True
    assert is_nonpublic_ip("8.8.8.8") is False


def test_discovery_filter_keeps_real_hosts():
    assert is_discovery_junk("10.1.2.255") is False
    assert is_discovery_junk("192.168.1.1") is False
    assert is_discovery_junk("127.0.0.1") is True
    assert is_discovery_junk("169.254.1.1") is True
    assert is_discovery_junk("224.0.0.1") is True
    assert is_discovery_junk("255.255.255.255") is True


def test_neighbor_table_sorts_and_drops_noise():
    sample = """
Interface: 192.168.1.20 --- 0xc
  192.168.1.10          aa-bb-cc-dd-ee-10     dynamic
  192.168.1.2           aa-bb-cc-dd-ee-02     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  169.254.1.1           aa-bb-cc-dd-ee-99     dynamic
fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff router
"""
    parsed = parse_neighbor_table(sample)
    assert [item["ip"] for item in parsed["IPv4"]] == ["192.168.1.2", "192.168.1.10"]
    assert parsed["IPv4"][0]["mac"] == "aa:bb:cc:dd:ee:02"
    assert parsed["IPv6"] == []


def test_gateway_prefers_ipv4():
    route = """
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25
"""
    assert parse_default_gateway(route) == "192.168.1.1"
    ipconfig = """
   Default Gateway . . . . . . . . . : fe80::1%12
   Default Gateway . . . . . . . . . : 10.0.0.1
"""
    assert parse_default_gateway(ipconfig) == "10.0.0.1"
    continuation = """
   Default Gateway . . . . . . . . . : fe80::1%12
                                       10.1.2.1
"""
    assert parse_default_gateway(continuation) == "10.1.2.1"
    linux = "default via 192.168.50.1 dev eth0 proto dhcp\n"
    assert parse_default_gateway(linux) == "192.168.50.1"
    bsd = "default            link#12            UCSc           en0\ndefault            172.16.0.1         UGSc           en0\n"
    assert parse_default_gateway(bsd) == "172.16.0.1"


def test_host_list_rejects_cidr():
    try:
        parse_host_list("192.168.1.0/24")
    except ValueError as exc:
        assert "CIDR" in str(exc)
    else:
        raise AssertionError("CIDR was accepted")
    assert parse_host_list("127.0.0.1, example.com") == ["127.0.0.1", "example.com"]


def test_vendor_lookup_uses_the_local_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(network_scanner, "cache_dir", lambda: str(tmp_path))
    network_scanner._OUI_CACHE.clear()
    (tmp_path / "oui-cache.json").write_text(json.dumps({"aa:bb:cc": "Example Vendor"}), encoding="utf-8")
    vendor = network_scanner._lookup_mac_vendor("aa-bb-cc-dd-ee-ff", allow_external=False)
    assert vendor == "Example Vendor"


def test_private_lookup_does_not_call_the_network():
    result = network_scanner.lookup_target_ip("192.168.1.20", allow_external=True)
    assert result["scope"] == "non-public"
    assert result["resolved_ip"] == "192.168.1.20"
    assert "No external lookup" in result["note"]


def test_public_lookup_stays_off_without_external():
    result = network_scanner.lookup_target_ip("1.1.1.1", allow_external=False)
    assert result["resolved_ip"] == "1.1.1.1"
    assert "disabled" in result["error"]
