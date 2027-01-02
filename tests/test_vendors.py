"""Producenci: z plików nmapa albo IEEE, a gdy ich nie ma, z tego, co mamy u siebie."""

import pytest

from pynmap import vendors


@pytest.fixture
def system(monkeypatch, tmp_path):
    """Pliki, które są w systemie: nazwa -> treść. Bez wpisu pliku nie ma."""
    files = {}

    def find(name):
        if name not in files:
            return None
        path = tmp_path / name.replace("/", "_")
        path.write_text(files[name], encoding="utf-8")
        return str(path)

    monkeypatch.setattr(vendors, "find_nmap_file", find)
    monkeypatch.setattr(vendors, "_IEEE_FILE", str(tmp_path / "oui.txt"))
    caches = vendors._system_prefixes, vendors._enterprises
    for cache in caches:
        cache.cache_clear()
    yield files
    for cache in caches:
        cache.cache_clear()


@pytest.mark.parametrize("mac, pretty", [
    ("a4cf12fe8b90", "A4:CF:12:FE:8B:90"), ("5c:CF:7F:B9:49:27", "5C:CF:7F:B9:49:27"), ("", None), (None, None)])
def test_both_ways_of_writing_an_address(mac, pretty):
    assert vendors.pretty_mac(mac) == pretty


def test_longest_prefix_wins(system):
    system["nmap-mac-prefixes"] = "# komentarz\n000C29 VMware\n70B3D5 IEEE Registration\n70B3D5123 Mała firma\n"
    assert vendors.mac_vendor("00:0c:29:01:02:03") == "VMware"
    assert vendors.mac_vendor("70:B3:D5:12:34:56") == "Mała firma"
    assert vendors.mac_vendor("70:B3:D5:99:34:56") == "IEEE Registration"
    assert vendors.mac_vendor("02:00:00:00:00:01") is None


def test_list_from_ieee(system, tmp_path):
    (tmp_path / "oui.txt").write_text("00-0C-29   (hex)\t\tVMware, Inc.\n000C29     (base 16)\t\tVMware, Inc.\n")
    assert vendors.mac_vendor("00:0C:29:01:02:03") == "VMware, Inc."


def test_no_list_at_all(system):
    assert vendors.mac_vendor("00:0C:29:01:02:03") is None


@pytest.mark.parametrize("number, expected", [
    (9, "ciscoSystems"), (14988, "MikroTik"), (41112, "Ubiquiti Networks, Inc."), (2, "IBM"), (50536, "iXsystems"),
    (134217727, "134217727"), (0, None),
])
def test_common_enterprises(system, number, expected):
    assert vendors.enterprise(number) == expected


def test_enterprises_from_nmap(system):
    system["nselib/data/enterprise_numbers.txt"] = "# komentarz\n9\tciscoSystems\n99999\tMała firma\n"
    assert vendors.enterprise(99999) == "Mała firma"
    assert vendors.enterprise(14988) == "14988"
