"""
Własna baza wzorców (pynmap/service-probes) na prawdziwych odpowiedziach usług.

Każda próbka ma dawać dokładnie taki wynik, jak zapisano, a każdy wzorzec musi
mieć próbkę. Wzorzec bez niej byłby tylko domysłem.
"""

from dataclasses import replace

import pytest
from service_samples import BUILT, LIVE

from pynmap.constants import Protocol
from pynmap.service_probes import BUILTIN_PROBES, ProbeDB, load_probes
from pynmap.services import ServiceInfo
from pynmap.udp_payloads import PAYLOADS, payloads_for

DB = load_probes(str(BUILTIN_PROBES))
PROBES = {(probe.protocol, probe.name): probe for probe in [DB.null, *DB.probes]}


@pytest.mark.parametrize("sample", LIVE + BUILT, ids=lambda s: f"{s.probe}-{s.name}")
def test_reply_is_recognised(sample):
    finding = PROBES[Protocol(sample.protocol), sample.probe].recognise(sample.reply)
    info = finding.info
    found = {name: getattr(info, name) for name in ("hostname", "ostype", "devicetype")
             if getattr(info, name)}
    assert (info.name, info.full_version()) == (sample.name, sample.version)
    assert found | ({"soft": True} if finding.soft else {}) == sample.extra


def test_every_pattern_has_a_sample():
    used = {
        PROBES[Protocol(sample.protocol), sample.probe].recognise(sample.reply).line
        for sample in LIVE + BUILT
    }
    unused = [match.text[:60] for probe in PROBES.values() for match in probe.matches
              if match.line not in used]
    assert unused == []


def test_file_is_plain_ascii_outside_comments():
    """Czytamy go jako latin-1, więc polska litera we wzorcu znaczyłaby dwa inne bajty."""
    for line in BUILTIN_PROBES.read_text(encoding="utf-8").splitlines():
        assert line.startswith("#") or line.isascii(), line


def test_udp_questions_are_the_same_as_in_the_udp_scan():
    """
    Tylko wtedy odpowiedź zebrana przez -sU pasuje do wzorców. Pytania bez wzorca
    są w porządku: skan nadal odróżnia dzięki nim port otwarty od milczącego.
    """
    for probe in DB.probes:
        if probe.protocol is Protocol.UDP and probe.name != "Tftp":
            for port in probe.ports:
                assert probe.payload in payloads_for(port), (probe.name, port)
    asked = {port for probe in DB.probes if probe.protocol is Protocol.UDP for port in probe.ports}
    assert set(PAYLOADS) - asked == {
        177, 427, 443, 520, 623, 853, 2049, 3283, 3389, 8443, 25565, 32410, 32412, 32414, 48899,
    }


def test_unknown_port_is_not_asked_forever():
    """Każda sonda bez odpowiedzi to kilka sekund, więc wszędzie pytamy tylko nielicznymi."""
    general = [probe.name for probe in DB.probes if probe.rarity <= 7]
    assert len(general) <= 8, general
    assert all(probe.ports or probe.tls_ports for probe in DB.probes if probe.rarity > 7)
    assert DB.is_excluded(9100, Protocol.TCP)


# ---------------------------------------------------------------------------
# Dwie bazy naraz: nmapa i nasza
# ---------------------------------------------------------------------------

FIRST = r"""
Probe TCP NULL q||
match ssh m|^SSH|
Probe TCP Get q|GET|
rarity 1
ports 80
match http m|^HTTP nginx ?(\S*)| p/nginx/ i/$1/ cpe:/a:f5:nginx/
match http m|^HTTP stary| p/Stary serwer/
softmatch http m|^HTTP|
"""
SECOND = r"""
Probe TCP NULL q||
match ssh m|^SSH-dropbear| p/Dropbear/
match esp m|^ESP| p/ESPHome/
Probe TCP TheSameQuestion q|GET|
rarity 1
ports 8123
match http m|^HTTP nginx.*Frigate| p/Frigate NVR/ v/0.15/ d/kamery/ cpe:/a:frigate:frigate/
match http m|^HTTP nginx| p/nginx plus/ v/1.24/ i/Debian/ h/www/ o/Linux/
match http m|^HTTP stary| h/dom/
match http m|^HTTP dom| p/Home Assistant/
softmatch http m|^HTTP$| h/drugi/
softmatch http m|^HTTP (\w+)| i/$1/
match pogoda m|^POGODA|
Probe TCP New q|HELLO|
rarity 2
ports 6053
match esp m|^HI|
"""


@pytest.fixture
def both():
    first = ProbeDB(FIRST, "pierwsza")
    first.extend(ProbeDB(SECOND, "druga"))
    return first


NGINX = ServiceInfo("http", "nginx", "1.24", hostname="www", ostype="Linux",
                    cpe=("cpe:/a:f5:nginx",))


@pytest.mark.parametrize("reply, expected, soft", [
    # obie znają ten sam program: pierwsza ma rację, druga dopisuje, czego brakuje
    (b"HTTP nginx", replace(NGINX, extrainfo="Debian"), False),
    (b"HTTP nginx (Ubuntu)", replace(NGINX, extrainfo="(Ubuntu)"), False),
    # za serwerem stoi coś, co rozpoznała tylko druga
    (b"HTTP nginx x Frigate", ServiceInfo("http", "nginx", extrainfo="x; Frigate NVR 0.15",
                                          devicetype="kamery", cpe=("cpe:/a:f5:nginx",)), False),
    (b"HTTP stary", ServiceInfo("http", "Stary serwer"), False),        # druga nie zna programu
    (b"HTTP dom", ServiceInfo("http", "Home Assistant"), False),        # zna go tylko druga
    (b"HTTP cos", ServiceInfo("http", extrainfo="cos"), True),          # obie tylko ogólnie
])
def test_second_database_completes_the_first(both, reply, expected, soft):
    finding = both.probes[0].recognise(reply)
    assert (finding.info, finding.soft) == (expected, soft)


def test_banners_are_checked_in_both_databases(both):
    assert both.null.recognise(b"SSH-dropbear").info == ServiceInfo("ssh", extrainfo="Dropbear")
    assert both.null.recognise(b"ESP 1").info.product == "ESPHome"
    assert both.null.recognise(b"nic") is None


def test_questions_of_the_second_database_stay_on_their_ports(both):
    """Zadawane wszędzie wydłużyłyby każdy skan o kilkadziesiąt sekund."""
    get, new = both.probes
    assert (new.name, new.rarity) == ("New", 9)
    assert get.ports == {80, 8123} and get.rarity == 1
    assert get.can_detect("http") and get.can_detect("pogoda") and not get.can_detect("esp")


def test_first_database_wins_a_draw():
    first, second = (ProbeDB(f"Probe TCP Get q|GET|\nsoftmatch http m|^HTTP| i/{name}/\n", name)
                     for name in ("pierwsza", "druga"))
    first.extend(second)
    assert first.probes[0].recognise(b"HTTP").info.extrainfo == "pierwsza"


# ---------------------------------------------------------------------------
# Własny plik użytkownika (--versiondb-add)
# ---------------------------------------------------------------------------

OWN = r"""
Exclude U:7
Probe TCP NULL q||
match czujnik m|^SSH-moj (\S+)| v/$1/
Probe TCP Strona q|GET|
ports 5000
match czujnik m|^HTTP nginx ([\d.]+)| p/Moja stacja/ v/$1/
Probe TCP Hej q|HEJ|
rarity 3
ports 5001
fallback Strona
match czujnik m|^HEJ|
Probe UDP Hej q|HEJ|
match czujnik m|^HEJ|
"""


@pytest.fixture
def with_own(both):
    both.add_own(ProbeDB(OWN, "moja"))
    return both


def test_own_patterns_go_first(with_own):
    get = next(probe for probe in with_own.probes if probe.name == "Get")
    info = get.recognise(b"HTTP nginx 2.0").info
    assert (info.name, info.product, info.version) == ("czujnik", "Moja stacja", "2.0")
    assert get.recognise(b"HTTP nginx").info.product == "nginx"        # reszta bazy działa dalej
    assert get.recognise(b"HTTP dom").info.product == "Home Assistant"
    assert get.ports == {80, 8123, 5000} and get.rarity == 1
    assert with_own.null.recognise(b"SSH-moj 7").info.version == "7"
    assert with_own.null.recognise(b"SSH-inny").info.name == "ssh"


def test_own_questions_are_asked_first_and_everywhere(with_own):
    names = [(probe.protocol, probe.name, probe.rarity) for probe in with_own.probes]
    assert names[:2] == [(Protocol.TCP, "Hej", 3), (Protocol.UDP, "Hej", 5)]
    hello = with_own.probes[0]
    assert hello.recognise(b"HEJ").info.name == "czujnik"
    assert hello.recognise(b"SSH-inny").info.name == "ssh"             # baner z bazy domyślnej
    assert with_own.probes[1].recognise(b"SSH-inny") is None           # w UDP banerów nie ma
    assert with_own.is_excluded(7, Protocol.UDP) and not with_own.is_excluded(7, Protocol.TCP)


def test_own_file_may_have_only_banners(tmp_path):
    path = tmp_path / "moje"
    path.write_text("Probe TCP NULL q||\nmatch czujnik m|^CZUJNIK|\n", encoding="utf-8")
    probes = load_probes(own=[str(path)])
    assert probes.null.recognise(b"CZUJNIK").info.name == "czujnik"
    assert len(probes.probes) == len(load_probes().probes)
    assert load_probes().null.recognise(b"CZUJNIK") is None            # domyślna bez zmian


def test_default_database_never_loses_to_ours():
    """Domyślna baza na wszystkich próbkach: wynik nie może być gorszy niż z samej naszej."""
    default = load_probes()
    known = {(probe.protocol, probe.payload): probe for probe in default.probes}
    for sample in LIVE + BUILT:
        ours = PROBES[Protocol(sample.protocol), sample.probe]
        probe = default.null if ours.is_null else known[ours.protocol, ours.payload]
        finding = probe.recognise(sample.reply)
        assert finding is not None, sample
        assert finding.soft <= sample.extra.get("soft", False), sample
        if finding.info.ostype is None:
            assert "ostype" not in sample.extra, sample
        if finding.info.devicetype is None:
            assert "devicetype" not in sample.extra, sample


def test_builtin_page_patterns_survive_a_known_http_server():
    """Panel ESPHome działa na aiohttp, które zna i nmap. Ma być widać jedno i drugie."""
    esphome, = (s for s in LIVE if s.version == "ESPHome dashboard")
    get = next(p for p in load_probes().probes if p.payload == PROBES[
        Protocol.TCP, "GetRequest"].payload)
    assert "ESPHome dashboard" in get.recognise(esphome.reply).info.full_version()
