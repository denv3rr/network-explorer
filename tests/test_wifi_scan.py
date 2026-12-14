import wifi_scan


def test_parse_windows_netsh_networks():
    sample = """
        SSID 1 : HomeNet
            Network type            : Infrastructure
            Authentication          : WPA2-Personal
            Encryption              : CCMP
            BSSID 1                 : aa:bb:cc:dd:ee:ff
            Signal                  : 78%
            Channel                 : 11
        SSID 2 : Guest
            BSSID 1                 : 11:22:33:44:55:66
            Signal                  : 52%
            Channel                 : 6
    """
    nets = wifi_scan.parse_windows_netsh_networks(sample)
    assert len(nets) == 2
    assert nets[0]["ssid"] == "HomeNet"
    assert nets[0]["signal"] == 78
    assert nets[0]["channel"] == 11
    assert "aa:bb:cc:dd:ee:ff" in nets[0]["bssids"]


def test_parse_nmcli_handles_escaped_colon():
    sample = "My\\:SSID:aa\\:bb\\:cc\\:dd\\:ee\\:ff:6:70:WPA2"
    nets = wifi_scan.parse_nmcli(sample)
    assert len(nets) == 1
    assert nets[0]["ssid"] == "My:SSID"
    assert nets[0]["bssids"] == ["aa:bb:cc:dd:ee:ff"]
    assert nets[0]["channel"] == 6
    assert nets[0]["signal"] == 70
    assert nets[0]["auth"] == "WPA2"


def test_windows_scan_keeps_strongest_bssid():
    sample = """
        SSID 1 : HomeNet
            Authentication          : WPA2-Personal
            BSSID 1                 : aa:bb:cc:dd:ee:01
            Signal                  : 40%
            Channel                 : 1
            BSSID 2                 : aa:bb:cc:dd:ee:02
            Signal                  : 88%
            Channel                 : 11
    """
    nets = wifi_scan.parse_windows_netsh_networks(sample)
    assert len(nets) == 1
    assert nets[0]["signal"] == 88
    assert nets[0]["channel"] == 11
    assert nets[0]["bssids"] == ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]
    assert nets[0]["auth"] == "WPA2-Personal"


def test_sort_networks_puts_missing_signal_last():
    ordered = wifi_scan.sort_networks(
        [{"ssid": "none", "signal": None}, {"ssid": "low", "signal": 10}, {"ssid": "high", "signal": 50}]
    )
    assert [item["ssid"] for item in ordered] == ["high", "low", "none"]
