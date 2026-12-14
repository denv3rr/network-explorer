from bluetooth_scan import describe_bluetooth_backend, normalize_discovery


class _Device:
    def __init__(self, name, address):
        self.name = name
        self.address = address


class _Adv:
    def __init__(self, rssi, service):
        self.rssi = rssi
        self.local_name = None
        self.service_data = service
        self.manufacturer_data = {6: b"\xff"}


def test_normalize_discovery_sorts_and_encodes_bytes():
    found = {
        "weak": (_Device("Weak", "aa"), _Adv(-80, {"svc": b"\x01\x02"})),
        "strong": (_Device(None, "bb"), _Adv(-40, {})),
        "dup": (_Device("Weak-2", "aa"), _Adv(-70, {})),
    }
    rows = normalize_discovery(found)
    assert [row["address"] for row in rows] == ["bb", "aa"]
    assert rows[0]["name"] == "Unknown"
    assert rows[1]["rssi"] == -70
    assert rows[1]["metadata"] == {} or rows[1]["metadata"].get("svc") in (None, "0102")
    weak = next(row for row in rows if row["address"] == "aa")
    assert weak["manufacturer_data"] == {"6": "ff"}


def test_winrt_mismatch_names_the_installed_python_tag():
    message = describe_bluetooth_backend(
        ModuleNotFoundError("No module named 'winrt._winrt'"),
        ["cp314-win_amd64"],
        (3, 15),
    )
    assert "Python 3.15" in message
    assert "cp314-win_amd64" in message
