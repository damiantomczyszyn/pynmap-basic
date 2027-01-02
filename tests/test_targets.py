"""Testy rozwijania specyfikacji celów (odpowiednik TargetGroup.cc)."""

import io
import socket
import time
from itertools import islice

import pytest

from pynmap.targets import (
    Target,
    TargetSpecError,
    ask_in_background,
    expand_spec,
    expand_specs,
    iter_targets,
    read_target_file,
    reverse_lookup,
)


def ips(spec):
    return ips_of(expand_spec(spec))


def ips_of(targets):
    return [t.ip for t in targets]


def test_single_ipv4():
    assert ips("192.168.1.1") == ["192.168.1.1"]


@pytest.mark.parametrize("spec", ["192.168.1.0/24", "192.168.1.77/24", "192.168.1.*"])
def test_a_network_means_every_address_in_it(spec):
    """
    Jak w nmapie: .0 i .255 też. Zwykłym adresem hosta bywają, gdy prawdziwa
    maska jest inna niż podana (np. /24 wycięte z /16).
    """
    result = ips(spec)
    assert len(result) == 256
    assert (result[0], result[-1]) == ("192.168.1.0", "192.168.1.255")


def test_cidr_32_includes_the_single_address():
    assert ips("10.0.0.5/32") == ["10.0.0.5"]


def test_cidr_31_includes_both():
    assert ips("10.0.0.0/31") == ["10.0.0.0", "10.0.0.1"]


def test_octet_range():
    assert ips("10.0.0.1-4") == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]


def test_octet_list():
    assert ips("10.0.0.1,5,9") == ["10.0.0.1", "10.0.0.5", "10.0.0.9"]


def test_multi_octet_ranges():
    result = ips("10.0.1-2.1-2")
    assert result == ["10.0.1.1", "10.0.1.2", "10.0.2.1", "10.0.2.2"]


def test_wildcard_octet():
    assert len(ips("10.0.0.*")) == 256


def test_ipv6_literal():
    targets = list(expand_spec("2001:db8::1"))
    assert len(targets) == 1
    assert targets[0].family == socket.AF_INET6
    assert targets[0].is_ipv6


@pytest.mark.parametrize("bad", ["10.0.0.300", "10.0.0.5-1", "10.0.0.0/33", "10.0.0.a"])
def test_rejects_bad_specs(bad):
    with pytest.raises(TargetSpecError):
        list(expand_spec(bad))


def test_expand_specs_dedupes():
    result = expand_specs(["10.0.0.1", "10.0.0.1", "10.0.0.2"])
    assert [t.ip for t in result] == ["10.0.0.1", "10.0.0.2"]


@pytest.mark.parametrize(
    "excluded, left",
    [
        ("10.0.0.2", "01345678"),
        ("10.0.0.0/30", "45678"),
        ("10.0.0.3-5,7", "01268"),
        ("10.0-3.*.0-6", "78"),
        (" 10.0.0.1 ", "02345678"),
        ("", "012345678"),
    ],
)
def test_exclude(excluded, left):
    result = ips_of(iter_targets(["10.0.0.0-8"], [excluded]))
    assert "".join(ip[-1] for ip in result) == left


def test_exclude_by_name_and_family():
    assert ips_of(iter_targets(["127.0.0.0-2"], ["localhost"])) == ["127.0.0.0", "127.0.0.2"]
    assert ips_of(iter_targets(["::1", "10.0.0.1"], ["10.*.*.*"])) == ["::1"]


def test_bad_exclusion_is_an_error():
    """Literówka w --exclude nie może po cichu przeskanować chronionego hosta."""
    for bad in ("10.0.0.300", "10.0.0.0/99", "nie.ma.takiej.invalid"):
        with pytest.raises(TargetSpecError, match="--exclude"):
            list(iter_targets(["10.0.0.1"], [bad]))


def test_huge_networks_are_expanded_lazily():
    first = list(islice(iter_targets(["10.0.0.0/8"]), 3))
    assert ips_of(first) == ["10.0.0.0", "10.0.0.1", "10.0.0.2"]
    with pytest.raises(TargetSpecError, match="2\\^64"):
        next(expand_spec("fe80::/64"))
    assert len(ips("2001:db8::/120")) == 256


# ---------------------------------------------------------------------------
# Nazwy DNS
# ---------------------------------------------------------------------------


@pytest.fixture
def dns(monkeypatch):
    """Nazwa z dwoma adresami IPv4 i jednym IPv6, IPv6 na początku."""
    table = {
        "dwa.test": ["2001:db8::1", "192.0.2.1", "192.0.2.2", "192.0.2.1"],
        "szesc.test": ["2001:db8::6"],
    }

    def getaddrinfo(name, _port, family=0, **_kwargs):
        found = [
            (socket.AF_INET6 if ":" in ip else socket.AF_INET, 1, 6, "", (ip, 0))
            for ip in table.get(name, [])
        ]
        found = [entry for entry in found if family in (0, entry[0])]
        if not found:
            raise socket.gaierror(-2, "Name or service not known")
        return found

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


def test_a_name_is_one_target(dns):
    """
    nmap skanuje pierwszy adres IPv4 i mówi o pozostałych. Skan wszystkich
    adresów usługi za CDN-em to często cudze serwery.
    """
    (target,) = expand_spec("dwa.test")
    assert (target.ip, target.hostname) == ("192.0.2.1", "dwa.test")
    assert target.other_addresses == ("192.0.2.2", "2001:db8::1")


def test_resolve_all_and_ipv6(dns):
    assert ips_of(expand_spec("dwa.test", all_addresses=True)) == [
        "192.0.2.1", "192.0.2.2", "2001:db8::1"
    ]
    assert ips_of(expand_spec("dwa.test", socket.AF_INET6)) == ["2001:db8::1"]
    assert ips_of(expand_spec("szesc.test")) == ["2001:db8::6"], "bez -6, ale innego nie ma"


def test_network_around_a_name(dns):
    targets = list(expand_spec("dwa.test/30"))
    assert ips_of(targets) == ["192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert [t.hostname for t in targets] == [None, "dwa.test", None, None]


def test_excluding_a_name_excludes_all_its_addresses(dns):
    """Skanujemy jeden adres nazwy, ale chronić trzeba każdy."""
    left = ips_of(iter_targets(["192.0.2.0-3", "2001:db8::1"], ["dwa.test"]))
    assert left == ["192.0.2.0", "192.0.2.3"]


def test_unknown_name_is_reported(dns):
    with pytest.raises(TargetSpecError, match="rozwiązać nazwy 'brak.test'"):
        list(expand_spec("brak.test"))


# ---------------------------------------------------------------------------
# Pliki z celami
# ---------------------------------------------------------------------------


def test_target_file(tmp_path):
    path = tmp_path / "cele.txt"
    path.write_text("10.0.0.1 10.0.0.2   # router\n\n#10.0.0.3\n\t10.0.0.4\n", encoding="utf-8")
    assert read_target_file(str(path)) == ["10.0.0.1", "10.0.0.2", "10.0.0.4"]
    assert read_target_file("-", io.StringIO("10.0.0.9\n")) == ["10.0.0.9"]


# ---------------------------------------------------------------------------
# Odwrotny DNS
# ---------------------------------------------------------------------------


def test_reverse_lookup_asks_many_at_once_and_gives_up(monkeypatch):
    """
    Router, który nie odpowiada na pytania o nieznane adresy, potrafi trzymać
    każde przez sekundy. Po kolei 254 takie pytania to kilkanaście minut.
    """
    def getnameinfo(address, _flags):
        ip = address[0]
        if ip.endswith(".13"):
            time.sleep(30)
        time.sleep(0.05)
        if ip.endswith(".7"):
            raise socket.gaierror(-2, "Name or service not known")
        return f"host-{ip.rsplit('.', 1)[1]}", "0"

    monkeypatch.setattr(socket, "getnameinfo", getnameinfo)
    targets = expand_specs(["10.0.0.1-60"])
    targets[0].hostname = "podana-przez-uzytkownika"
    started = time.perf_counter()
    reverse_lookup(targets, timeout_s=1.0)
    assert time.perf_counter() - started < 2.0
    assert targets[0].reverse_dns is None
    assert targets[1].reverse_dns == "host-2"
    assert targets[59].reverse_dns == "host-60"
    assert (targets[6].reverse_dns, targets[12].reverse_dns) == (None, None)


def test_background_questions_stop_after_the_deadline():
    """Kto przestał czekać, nie chce, żeby w tle szło jeszcze 49 zapytań."""
    asked = []

    def ask(target):
        asked.append(target.ip)
        time.sleep(0.2)

    wait = ask_in_background(expand_specs(["10.0.0.1-50"]), ask, workers=1)
    wait(0.05)
    time.sleep(0.4)
    assert asked == ["10.0.0.1"]


@pytest.mark.parametrize(
    "answer, shown",
    [
        ("drukarka-2.dom_owy.example", "drukarka-2.dom_owy.example"),
        ("x\nHost: 10.9.9.9 ()\tPorts: 666/open/tcp", "x*Host:*10.9.9.9****Ports:*666*open*tcp"),
        ("\x1b[2J\x9b31m\u202e<b>", "**2J*31m**b*"),
    ],
)
def test_names_from_dns_cannot_forge_the_report(monkeypatch, answer, shown):
    """Nazwę z odwrotnego DNS ustala właściciel skanowanej sieci."""
    monkeypatch.setattr(socket, "getnameinfo", lambda _address, _flags: (answer, "0"))
    target = Target(ip="10.0.0.1")
    reverse_lookup([target])
    assert target.reverse_dns == shown


def test_localhost_resolves():
    targets = list(expand_spec("localhost"))
    assert targets
    assert any(t.ip in ("127.0.0.1", "::1") for t in targets)
    assert targets[0].hostname == "localhost"


def test_display_name_with_hostname():
    targets = list(expand_spec("localhost"))
    name = targets[0].display_name
    assert "localhost" in name and "(" in name
