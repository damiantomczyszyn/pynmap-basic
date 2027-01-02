"""Przedstawienie się przez NTLM. Oczekiwane wartości podał nmap na tych samych danych."""

import struct
from datetime import datetime, timezone

import pytest
from ntlm_server import (
    COMPUTER,
    DNS_COMPUTER,
    DNS_DOMAIN,
    DOMAIN,
    FLAGS,
    NOON,
    TIME,
    WITH_VERSION,
    challenge,
    in_credssp,
)

from pynmap import ntlm
from pynmap.links import NoAnswer

WHOLE = {
    "Target_Name": "DOM", "NetBIOS_Domain_Name": "DOM", "NetBIOS_Computer_Name": "BIURO",
    "DNS_Domain_Name": "dom.lan", "DNS_Computer_Name": "biuro.dom.lan", "DNS_Tree_Name": "dom.lan",
    "Product_Version": "10.0.20348", "System_Time": "2023-12-30T08:53:20+00:00",
}


def known(answer):
    return {name: value for name, value in ntlm.introduction(answer).items() if value is not None}


@pytest.mark.parametrize("wrap", [bytes, in_credssp, lambda token: b"HTTP/1.1 401\r\n\r\n" + token])
def test_introduction(wrap):
    found = known(wrap(challenge()))
    assert found == WHOLE
    assert list(found) == list(WHOLE)                        # kolejność z tabeli nmapa


@pytest.mark.parametrize("change, expected", [
    ({"target": ""}, {name: value for name, value in WHOLE.items() if name != "Target_Name"}),
    ({"pairs": {}}, {"Target_Name": "DOM", "Product_Version": "10.0.20348"}),
    ({"pairs": {DNS_COMPUTER: "x", DOMAIN: "", FLAGS: b"\2\0\0\0", COMPUTER: "k"}, "version": (6, 1, 7601)},
     {"Target_Name": "DOM", "NetBIOS_Computer_Name": "k", "DNS_Computer_Name": "x",
      "Product_Version": "6.1.7601"}),
    ({"target": "DOMENA", "pairs": {COMPUTER: "PC"}, "version": None},       # Windows 2000
     {"Target_Name": "DOMENA", "NetBIOS_Computer_Name": "PC"}),
    ({"pairs": {}, "version": None, "flags": WITH_VERSION}, {"Target_Name": "DOM"}),
    ({"target": "BIURO\xa3", "pairs": {}, "flags": 0, "version": (5, 1, 2600)},
     {"Target_Name": "BIURO\xa3", "Product_Version": "5.1.2600"}),
    ({"target": "ŻÓŁW", "pairs": {DNS_DOMAIN: "żółw.lan"}},
     {"Target_Name": "ŻÓŁW", "DNS_Domain_Name": "żółw.lan", "Product_Version": "10.0.20348"}),
    ({"pairs": {TIME: (NOON + 9_999_999).to_bytes(8, "little")}},            # ułamki sekund przepadają
     {"Target_Name": "DOM", "Product_Version": "10.0.20348", "System_Time": WHOLE["System_Time"]}),
    ({"pairs": {TIME: bytes(8)}}, {"Target_Name": "DOM", "Product_Version": "10.0.20348"}),
    ({"pairs": {TIME: b"\xff" * 8}}, {"Target_Name": "DOM", "Product_Version": "10.0.20348"}),
])
def test_what_servers_leave_out(change, expected):
    assert known(challenge(**change)) == expected


def test_end_of_the_list_is_respected():
    data = challenge(pairs={DOMAIN: "DOM", 0: b"", COMPUTER: "po końcu"})
    assert "NetBIOS_Computer_Name" not in known(data)


@pytest.mark.parametrize("cut", range(0, 170, 5))
def test_cut_message_gives_less_but_never_breaks(cut):
    data = challenge()[:cut]
    if cut < 48:
        with pytest.raises(NoAnswer):
            ntlm.introduction(data)
    else:
        assert known(data).keys() <= WHOLE.keys()


def test_sizes_and_places_that_lead_nowhere():
    data = bytearray(challenge())
    struct.pack_into("<HHI", data, 12, 9, 9, 0xFFFFFFF0)
    struct.pack_into("<HHI", data, 40, 0xFFFF, 0xFFFF, 0xFFFFFFF0)
    assert known(bytes(data)) == {"Product_Version": "10.0.20348"}


@pytest.mark.parametrize("answer", [
    b"", b"NTLMSSP\0", ntlm.HELLO + bytes(40), b"SSPNTLM\0" + bytes(60),
    b"NTLMSSP\0\3\0\0\0" + bytes(60),
])
def test_something_else(answer):
    with pytest.raises(NoAnswer):
        ntlm.introduction(answer)


def test_hello():
    """Pola według [MS-NLMP] 2.2.1.1."""
    signature, kind, flags, domain, workstation, major, minor, build, revision = struct.unpack(
        "<8sIIQQBBH3xB", ntlm.HELLO)
    assert (signature, kind, domain, workstation) == (b"NTLMSSP\0", 1, 0, 0)
    assert (major, minor, build, revision) == (10, 0, 0, 15)
    for needed in (0x1, 0x4, 0x10, 0x20, 0x200, 0x8000, 0x80000, 0x2000000, 0x20000000, 0x40000000):
        assert flags & needed


@pytest.mark.parametrize("ticks, expected", [
    (0, None), (1 << 64, None),
    (116_444_736_000_000_000, datetime(1970, 1, 1, tzinfo=timezone.utc)),
    (116_444_736_000_000_010, datetime(1970, 1, 1, microsecond=1, tzinfo=timezone.utc)),
])
def test_windows_time(ticks, expected):
    assert ntlm.windows_time(ticks) == expected
