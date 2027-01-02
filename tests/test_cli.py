"""
Testy warstwy CLI — odpowiednik parsowania opcji z nmap.cc.

Najgorszy błąd w tej warstwie to cichy: skan czegoś innego, niż poproszono,
z kodem wyjścia 0.
"""

import contextlib
import json
import socket
import subprocess
import sys
import textwrap
import threading
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from pynmap import wire
from pynmap.cli import (
    Outputs,
    UsageError,
    build_options,
    build_parser,
    build_plan,
    build_progress,
    build_scans,
    build_timing,
    check_no_port_options,
    main,
    parse_args,
    parse_time,
    resolve_ports,
)
from pynmap.constants import Protocol, ScanType, TcpFlags
from pynmap.discovery import PingKind, PingProbe
from pynmap.engine import HostReport, ScanOptions
from pynmap.ports import PortSpecError
from pynmap.services import ServiceDB
from pynmap.targets import Target


@pytest.fixture
def services():
    return ServiceDB(prefer_system=False)


def _args(argv):
    return parse_args(argv)


def tcp_ports(argv, services):
    """Porty, które przeskanowałoby to polecenie bez -sU."""
    return resolve_ports(_args([*argv, "127.0.0.1"]), services, [Protocol.TCP])[Protocol.TCP]


def scans(*argv, services=None):
    """Skany portów, które uruchomiłoby to polecenie."""
    args = _args([*argv, "127.0.0.1"])
    return build_scans(args, build_options(args), services or ServiceDB(prefer_system=False))


# ---------------------------------------------------------------------------
# resolve_ports() — "nie podano" to nie to samo co "podano zero"
# ---------------------------------------------------------------------------


@pytest.fixture
def big_services(tmp_path):
    """Baza z 2000 portów; częstotliwość maleje z numerem."""
    path = tmp_path / "nmap-services"
    path.write_text(
        "".join(f"usluga{p}\t{p}/tcp\t{1 / p:.6f}\n" for p in range(1, 2001)), encoding="utf-8"
    )
    return ServiceDB(services_path=str(path))


@pytest.mark.parametrize(
    "options, count",
    [([], 1000), (["-F"], 100), (["--top-ports", "7"], 7), (["-p", "-"], 65535)],
)
def test_default_port_counts_are_those_of_nmap(big_services, options, count):
    """Liczby wpisane wprost, bo porównanie ze stałą z kodu niczego nie pilnuje."""
    assert len(tcp_ports([*options], big_services)) == count


def test_small_builtin_database_is_used_whole(services):
    assert len(tcp_ports([], services)) == services.available_top_ports()


@pytest.mark.parametrize("spec, ports", [
    (["-p", "-3"], [1, 2, 3]), (["-p-3"], [1, 2, 3]), (["-p22"], [22]), (["-p", "80,22"], [22, 80]),
])
def test_port_option_spellings(services, spec, ports):
    """`-p -1024` to w nmapie 1-1024, choć wygląda jak kolejna opcja."""
    assert tcp_ports([*spec], services) == ports


def test_exclude_ports(services):
    assert tcp_ports(["-p", "1-10,80", "--exclude-ports", "2-9,http"], services) == [1, 10]
    with pytest.raises(PortSpecError, match="nie został"):
        tcp_ports(["-p", "80", "--exclude-ports", "-100"], services)


def test_explicit_port_spec_wins(services):
    assert tcp_ports(["-p", "22,80"], services) == [22, 80]


def test_empty_port_spec_is_an_error(services):
    """`-p ""` to literówka albo nierozwinięta zmienna, nie skan top 100."""
    with pytest.raises(PortSpecError):
        tcp_ports(["-p", ""], services)


def test_top_ports_zero_is_an_error(services):
    with pytest.raises(PortSpecError):
        tcp_ports(["--top-ports", "0"], services)


def test_top_ports_negative_is_an_error(services):
    with pytest.raises(PortSpecError):
        tcp_ports(["--top-ports=-5"], services)


def test_top_ports_positive_works(services):
    assert len(tcp_ports(["--top-ports", "5"], services)) == 5


@pytest.mark.parametrize("options", [
    ["-p", "22", "--top-ports", "5"], ["-p", "", "--top-ports", "5"], ["-F", "-p", "22"],
    ["-F", "--top-ports", "5"],
])
def test_port_options_are_mutually_exclusive(services, options):
    """Konflikt wykrywany po `is not None`, więc pusty -p też się liczy."""
    with pytest.raises(UsageError, match="wykluczają"):
        tcp_ports([*options], services)


def test_top_ports_clamped_to_database_size(services):
    ports = tcp_ports(["--top-ports", "999999"], services)
    assert len(ports) == services.available_top_ports()


# ---------------------------------------------------------------------------
# parse_time() — notacja nmapa
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        ("500ms", 0.5),
        ("30s", 30.0),
        ("5m", 300.0),
        ("2h", 7200.0),
        ("45", 45.0),
        ("1.5s", 1.5),
    ],
)
def test_parse_time_units(text, expected):
    assert parse_time(text) == pytest.approx(expected)


@pytest.mark.parametrize("text", ["", "abc", "10x", "-5s", "s"])
def test_parse_time_rejects_garbage(text):
    import argparse

    with pytest.raises(argparse.ArgumentTypeError):
        parse_time(text)


# ---------------------------------------------------------------------------
# Domyślny typ skanu i flagi
# ---------------------------------------------------------------------------


def test_scan_type_flags_are_mutually_exclusive():
    with pytest.raises(SystemExit):
        build_parser().parse_args(["-sT", "-sS", "127.0.0.1"])


def test_default_timing_is_normal():
    assert _args(["127.0.0.1"]).timing_level == 3


def test_randomize_is_on_unless_dash_r():
    assert _args(["127.0.0.1"]).randomize is True
    assert _args(["-r", "127.0.0.1"]).randomize is False


# ---------------------------------------------------------------------------
# --min/--max-parallelism: wartosci, ktore zabijaly skan
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("flag", ["--min-parallelism", "--max-parallelism"])
def test_negative_parallelism_is_rejected(flag):
    """
    Ujemne okno dawalo cwnd < 0, send_ok() na zawsze False i skan krecacy sie
    bez konca na 100% CPU, bez ani jednej linii wyjscia.
    """
    with pytest.raises(SystemExit):
        build_parser().parse_args([flag, "-1", "127.0.0.1"])


@pytest.mark.parametrize("flag", ["--min-parallelism", "--max-parallelism"])
def test_zero_parallelism_means_no_limit(flag):
    args = build_parser().parse_args([flag, "0", "127.0.0.1"])
    assert getattr(args, flag.lstrip("-").replace("-", "_")) == 0


@pytest.mark.parametrize("flag", ["--min-parallelism", "--max-parallelism"])
def test_non_integer_parallelism_is_rejected(flag):
    with pytest.raises(SystemExit):
        build_parser().parse_args([flag, "abc", "127.0.0.1"])


def test_min_above_max_parallelism_is_rejected():
    """Sprzeczne okno: dotad max bylo po cichu wyrzucane i flaga nic nie robila."""
    assert main(["-sT", "-p", "22", "-n", "--min-parallelism", "5",
                 "--max-parallelism", "2", "127.0.0.1"]) == 2


def test_min_below_max_parallelism_is_accepted():
    args = build_parser().parse_args(
        ["--min-parallelism", "2", "--max-parallelism", "5", "127.0.0.1"]
    )
    assert (args.min_parallelism, args.max_parallelism) == (2, 5)


# ---------------------------------------------------------------------------
# Wartosci idace prosto do pol naglowka pakietu
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["0", "256", "999", "-1", "abc"])
def test_ttl_outside_header_range_is_rejected(value):
    """--ttl 999 konczylo skan niezlapanym struct.error w srodku budowy pakietu."""
    with pytest.raises(SystemExit):
        build_parser().parse_args(["--ttl", value, "127.0.0.1"])


@pytest.mark.parametrize("value", ["1", "64", "255"])
def test_valid_ttl_is_accepted(value):
    assert build_parser().parse_args(["--ttl", value, "127.0.0.1"]).ttl == int(value)


@pytest.mark.parametrize("value", ["65536", "99999", "-1", "abc"])
def test_source_port_outside_range_is_rejected(value):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["-g", value, "127.0.0.1"])


@pytest.mark.parametrize("value", ["0", "53", "65535"])
def test_valid_source_port_is_accepted(value):
    args = build_parser().parse_args(["-g", value, "127.0.0.1"])
    assert args.source_port == int(value)


@pytest.mark.parametrize("value", ["nie-ip", "999.1.1.1", "example.com", ""])
def test_invalid_source_ip_is_rejected(value):
    """-S nazwa konczylo skan OSError-em z inet_aton."""
    with pytest.raises(SystemExit):
        build_parser().parse_args(["-S", value, "127.0.0.1"])


@pytest.mark.parametrize("value", ["10.0.0.1", "127.0.0.1", "::1"])
def test_valid_source_ip_is_accepted(value):
    assert build_parser().parse_args(["-S", value, "127.0.0.1"]).source_ip == value


# ---------------------------------------------------------------------------
# Pusta sciezka wyjscia nie moze gubic raportu
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("flag", ["-oN", "-oG", "-oJ"])
def test_empty_output_path_is_an_error(flag):
    """
    `-oJ ""` (np. z nierozwinietej zmiennej) bylo traktowane jak brak flagi:
    skan sie wykonywal, raport przepadal, kod wyjscia 0.
    """
    assert main(["-sT", "-p", "22", "-n", flag, "", "127.0.0.1"]) == 2


@pytest.mark.parametrize("flag", ["-oN", "-oG", "-oJ"])
def test_whitespace_output_path_is_an_error(flag):
    assert main(["-sT", "-p", "22", "-n", flag, "   ", "127.0.0.1"]) == 2


def test_real_output_path_still_works(tmp_path):
    out = tmp_path / "wynik.json"
    assert main(["-sT", "-p", "22", "-n", "-oJ", str(out), "127.0.0.1"]) == 0
    assert out.exists() and out.stat().st_size > 0


# ---------------------------------------------------------------------------
# --services: jawnie podany plik nie moze byc cicho ignorowany
# ---------------------------------------------------------------------------


def test_unreadable_explicit_services_file_is_an_error():
    """
    Literowka w --services dawala --top-ports N liczone z INNEJ bazy niz
    zamowiona, bez slowa ostrzezenia.
    """
    assert main(["-sT", "--services", "/nie/ma/takiego/pliku",
                 "--top-ports", "3", "-n", "127.0.0.1"]) == 2


def test_services_file_without_tcp_entries_is_an_error(tmp_path):
    bad = tmp_path / "pusty-services"
    bad.write_text("# tylko komentarz\nfoo\t53/udp\t0.5\n", encoding="utf-8")
    assert main(["-sT", "--services", str(bad),
                 "--top-ports", "3", "-n", "127.0.0.1"]) == 2


# ---------------------------------------------------------------------------
# Nowe opcje: od zapisu do ustawień skanu
# ---------------------------------------------------------------------------


@pytest.fixture
def privileged(monkeypatch):
    monkeypatch.setattr("pynmap.cli.raw_scan_available", lambda: True)


def _opts(*argv):
    """Opcje pierwszego skanu."""
    return scans("-p", "80", *argv)[0]


@pytest.mark.parametrize("option, scan_type", [
    ("-sS", ScanType.SYN), ("-sT", ScanType.CONNECT), ("-sA", ScanType.ACK),
    ("-sW", ScanType.WINDOW), ("-sF", ScanType.FIN), ("-sN", ScanType.NULL),
    ("-sX", ScanType.XMAS), ("-sM", ScanType.MAIMON), ("-sU", ScanType.UDP),
])
def test_scan_types(option, scan_type):
    assert _opts(option).scan_type is scan_type


@pytest.mark.parametrize("available, scan_type", [(True, ScanType.SYN), (False, ScanType.CONNECT)])
def test_default_scan_type_depends_on_privileges(monkeypatch, available, scan_type):
    monkeypatch.setattr("pynmap.cli.raw_scan_available", lambda: available)
    assert _opts().scan_type is scan_type


def test_unprivileged(monkeypatch, capsys):
    """--unprivileged działa także wtedy, gdy uprawnienia są, i tylko na ten jeden skan."""
    monkeypatch.setattr("pynmap.wire.unprivileged", False)
    assert main(["-sS", "-p", "80", "-n", "--unprivileged", "127.0.0.1"]) == 1
    assert "-sS nie zadziała, bo opcja --unprivileged" in capsys.readouterr().err
    assert main(["-p", "80", "-n", "--unprivileged", "127.0.0.1", "-oX", "-"]) == 0
    assert '<scaninfo type="connect"' in capsys.readouterr().out
    assert main(["-sL", "-n", "127.0.0.1"]) == 0
    assert wire.unprivileged is False


@pytest.mark.parametrize("options, allowed", [
    ((), True), (("-sS",), False), (("--scanflags", "FIN"), False), (("-sT",), False),
])
def test_only_the_default_scan_may_turn_into_connect(privileged, options, allowed):
    """Wybrany typ i własne flagi zostają: connect() po cichu zrobiłby co innego."""
    assert _opts(*options).connect_fallback is allowed


@pytest.mark.parametrize("text, flags", [
    ("SYNFIN", TcpFlags.SYN | TcpFlags.FIN), ("urgPSH", TcpFlags.URG | TcpFlags.PSH),
    ("9", TcpFlags.PSH | TcpFlags.FIN), ("0x12", TcpFlags.SYN | TcpFlags.ACK), ("0", TcpFlags(0)),
])
def test_scanflags(text, flags):
    assert _opts("-sS", "--scanflags", text).tcp_flags == flags


@pytest.mark.parametrize("text", ["FOO", "SYNFOO", "256", ""])
def test_wrong_scanflags_are_rejected(text):
    """nmap na "FOO" wysyła pakiety bez flag i nic o tym nie mówi."""
    if text == "":
        assert _opts("-sS", "--scanflags", text).tcp_flags == 0
        return
    with pytest.raises(SystemExit):
        _args(["-sS", "--scanflags", text, "127.0.0.1"])


def test_scanflags_need_a_raw_scan():
    with pytest.raises(UsageError, match="scanflags"):
        _opts("-sT", "--scanflags", "SYN")


@pytest.mark.parametrize("name, level", [("4", 4), ("aggressive", 4), ("Paranoid", 0)])
def test_timing_templates_have_names(name, level):
    assert _opts("-T", name).timing.level == level
    assert _opts(f"-T{name}").timing.level == level


@pytest.mark.parametrize(
    "options, expected",
    [
        ([], (100, 1000, 10_000)),
        (["--initial-rtt-timeout", "50ms"], (50, 50, 10_000)),
        (["--min-rtt-timeout", "3s"], (3000, 3000, 10_000)),
        (["--max-rtt-timeout", "200ms"], (100, 200, 200)),
        (["--max-rtt-timeout", "20ms"], (20, 20, 20)),
        (["--min-rtt-timeout", "5s", "--max-rtt-timeout", "1s"], (1000, 1000, 1000)),
    ],
)
def test_rtt_timeouts_stay_consistent(options, expected):
    """Zawsze min <= initial <= max; przy sprzeczności decyduje max, jak w nmapie."""
    timing = build_timing(_args([*options, "127.0.0.1"]))
    assert (timing.min_rtt_timeout_ms, timing.initial_rtt_timeout_ms,
            timing.max_rtt_timeout_ms) == expected


def test_timing_details_do_not_leak_between_runs():
    build_timing(_args(["-T4", "--max-rtt-timeout", "20ms", "127.0.0.1"]))
    assert build_timing(_args(["-T4", "127.0.0.1"])).max_rtt_timeout_ms == 1250


@pytest.mark.parametrize("option", ["--min-rate", "--max-rate"])
@pytest.mark.parametrize("value", ["0", "-5", "abc", "inf", "nan"])
def test_rates_must_be_positive(option, value):
    with pytest.raises(SystemExit):
        _args([f"{option}={value}", "127.0.0.1"])


def test_contradictory_rates():
    with pytest.raises(UsageError, match="min-rate"):
        _opts("--min-rate", "100", "--max-rate", "10")
    assert _opts("--min-rate", "10", "--max-rate", "100").max_rate == 100


def test_ping_options():
    plan = build_plan(_args(["-PE", "-PS22,443", "-PA", "-PP", "10.0.0.1"]))
    assert plan.ping_probes == (
        PingProbe(PingKind.ECHO), PingProbe(PingKind.SYN, 22), PingProbe(PingKind.SYN, 443),
        PingProbe(PingKind.ACK, 80), PingProbe(PingKind.TIMESTAMP),
    )


def test_bare_ping_option_does_not_swallow_the_target():
    """`-PS 10.0.0.1`: adres to cel, a nie lista portów."""
    args = _args(["-PS", "10.0.0.1"])
    assert args.targets == ["10.0.0.1"]
    assert build_plan(args).ping_probes == (PingProbe(PingKind.SYN, 80),)


@pytest.mark.parametrize("options, stages", [
    ([], (False, True)), (["-Pn"], (False, False)), (["-sn"], (False, True)),
    (["-sL"], (True, False)),
])
def test_stages(options, stages):
    plan = build_plan(_args([*options, "10.0.0.1"]))
    assert (plan.list_only, plan.ping) == stages


@pytest.mark.parametrize("options", [
    ["-sn", "-p", "80"], ["-sn", "-F"], ["-sL", "--top-ports", "5"], ["-sn", "-sS"],
    ["-sn", "-sU"], ["-sn", "-sV"], ["-sn", "-sC"], ["-sL", "--script", "http-title"], ["-sn", "-A"],
    ["-sn", "-O"],
])
def test_port_options_without_a_port_scan(options):
    with pytest.raises(UsageError, match="nie ma sensu"):
        check_no_port_options(_args([*options, "10.0.0.1"]))


@pytest.mark.parametrize("option, meaning", [
    ("-sO", "protokołów"), ("-PY53", "ping SCTP"),
    ("--script-updatedb", "niepotrzebne"),
])
def test_missing_nmap_options_are_explained(option, meaning, capsys):
    assert main([option, "127.0.0.1"]) == 2
    assert meaning in capsys.readouterr().err


def test_really_unknown_option(capsys):
    with pytest.raises(SystemExit):
        main(["--nie-ma-takiej", "127.0.0.1"])
    assert "nieznany argument: --nie-ma-takiej" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Cele z plików
# ---------------------------------------------------------------------------


def test_target_and_exclude_files(tmp_path, capsys):
    cele, bez = tmp_path / "cele", tmp_path / "bez"
    cele.write_text("10.0.0.0/30  # sieć\n", encoding="utf-8")
    bez.write_text("10.0.0.1\n", encoding="utf-8")
    assert main(["-sL", "-n", "-iL", str(cele), "--excludefile", str(bez),
                 "--exclude", "10.0.0.3", "10.0.0.9"]) == 0
    out = capsys.readouterr().out
    assert [line.split()[-1] for line in out.splitlines() if "report for" in line] == [
        "10.0.0.9", "10.0.0.0", "10.0.0.2"
    ]


@pytest.mark.parametrize("argv, message", [
    (["-sL", "-iL", "/nie/ma/pliku"], "nie udało się odczytać"),
    (["-sL"], "nie podano żadnego celu"),
    (["-sL", "10.0.0.1", "--exclude", "10.0.0.0/24"], "nie został żaden cel"),
    (["-sL", "10.0.0.0/99"], "CIDR"),
])
def test_target_errors(argv, message, capsys):
    assert main(argv) == 2
    assert message in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Pliki wynikowe
# ---------------------------------------------------------------------------


def _scan(port, *argv):
    return main(["-sT", "-n", "-Pn", "-p", str(port), *argv, "127.0.0.1"])


def test_all_formats_at_once(listener, tmp_path, capsys):
    base = tmp_path / "wynik"
    assert _scan(listener, "-oA", str(base), "-oJ", str(tmp_path / "wynik.json")) == 0
    screen = capsys.readouterr().out
    assert f"{listener}/tcp open" in screen
    assert base.with_suffix(".nmap").read_text(encoding="utf-8") == screen
    assert f"{listener}/open/tcp" in base.with_suffix(".gnmap").read_text(encoding="utf-8")
    assert f'portid="{listener}"' in base.with_suffix(".xml").read_text(encoding="utf-8")
    assert f'"port": {listener}' in (tmp_path / "wynik.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("option, first", [("-oX", "<?xml"), ("-oG", "# pynmap"), ("-oJ", "{")])
def test_dash_sends_one_format_to_the_screen(listener, capsys, option, first):
    """`-oX - | xmllint -` nie zadziała, jeśli zmieszamy XML z tabelą."""
    assert _scan(listener, option, "-") == 0
    out = capsys.readouterr().out
    assert out.startswith(first)
    assert "Host is up" not in out
    assert _scan(listener, "-oX", "-", "-oG", "-") == 2


def test_results_reach_the_file_as_they_come(tmp_path, services):
    """
    Skan sieci trwa godzinę, a proces może zostać zabity. To, co pokazaliśmy
    na ekranie, ma już być na dysku, a nie w buforze.
    """
    path = tmp_path / "wynik"
    outputs = Outputs(_args(["-oG", str(path), "10.0.0.1"]), services)
    outputs.emit("host", HostReport.without_ports(Target(ip="10.0.0.1", up=True)))
    assert "Host: 10.0.0.1" in path.read_text(encoding="utf-8")
    outputs.close()


def test_append_output(listener, tmp_path):
    path = tmp_path / "log"
    for _ in range(2):
        assert _scan(listener, "-oG", str(path), "--append-output") == 0
    assert path.read_text(encoding="utf-8").count("Status: Up") == 2
    assert _scan(listener, "-oG", str(path)) == 0
    assert path.read_text(encoding="utf-8").count("Status: Up") == 1


def test_unwritable_path_is_reported_before_scanning(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("pynmap.cli.run", lambda *_: pytest.fail("skan ruszył"))
    assert _scan(80, "-oX", str(tmp_path / "nie-ma" / "wynik.xml")) == 2
    assert "nie udało się zapisać" in capsys.readouterr().err


def test_ctrl_c_keeps_what_was_found(listener, monkeypatch, capsys, tmp_path):
    """Przerwany skan ma oddać zmierzone porty i zamknąć pliki poprawnie."""
    from pynmap.engine import UltraScan

    waits = []
    wait = UltraScan._wait_for_replies

    def interrupted(self):
        waits.append(1)
        if len(waits) > 3:
            raise KeyboardInterrupt
        wait(self)

    monkeypatch.setattr(UltraScan, "_wait_for_replies", interrupted)
    # -r: port otwarty idzie pierwszy, zanim zabraknie obrotów pętli
    path = tmp_path / "wynik.xml"
    assert main(["-sT", "-n", "-Pn", "-r", "-p", f"{listener}-65535", "--max-parallelism", "1",
                 "-oX", str(path), "127.0.0.1"]) == 130
    captured = capsys.readouterr()
    assert f"{listener}/tcp" in captured.out
    assert "przerwano przez użytkownika" in captured.out
    assert "przerwano" in captured.err
    root = ET.parse(path).getroot()
    assert root.find("runstats/finished").get("exit") == "error"
    assert [p.get("portid") for p in root.iter("port") if
            p.find("state").get("state") == "open"] == [str(listener)]


def test_verbose_announces_open_ports_at_once(listener, capsys):
    assert _scan(listener, "-v") == 0
    out = capsys.readouterr().out
    assert out.index(f"Discovered open port {listener}/tcp on 127.0.0.1") < out.index("PORT")


def test_version_is_the_same_everywhere(capsys):
    """Wersja z pyproject.toml (pakiet) i z output.py (raporty) to jedna liczba."""
    text = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    declared = next(line for line in text.splitlines() if line.startswith("version = "))
    with pytest.raises(SystemExit):
        main(["--version"])
    assert capsys.readouterr().out.split()[-1] == declared.split('"')[1]


# ---------------------------------------------------------------------------
# UDP i łączenie skanów
# ---------------------------------------------------------------------------


def _summary(found):
    return [(scan.scan_type, scan.ports) for scan in found]


@pytest.mark.parametrize("options, expected", [
    (["-sU", "-p", "53,161"], [(ScanType.UDP, [53, 161])]),
    # kolejność jak w nmapie: surowe TCP, UDP, na końcu -sT
    (["-sU", "-sS", "-p", "53"], [(ScanType.SYN, [53]), (ScanType.UDP, [53])]),
    (["-sT", "-sU", "-p", "T:80,U:53"], [(ScanType.UDP, [53]), (ScanType.CONNECT, [80])]),
    (["-sU", "-p", "domain,U:5353"], [(ScanType.UDP, [53, 5353])]),
])
def test_udp_scan_alone_and_with_tcp(options, expected):
    assert _summary(scans(*options)) == expected


def test_default_ports_come_from_each_protocol(tmp_path):
    path = tmp_path / "nmap-services"
    path.write_text("".join(
        f"u{port}\t{port}/udp\t{1 / port:.6f}\nt{port}\t{port + 5000}/tcp\t{1 / port:.6f}\n"
        for port in range(1, 2001)
    ), encoding="utf-8")
    db = ServiceDB(services_path=str(path))
    udp, = scans("-sU", services=db)
    assert (len(udp.ports), udp.ports[-1]) == (1000, 1000)
    syn, udp = scans("-sS", "-sU", "-F", services=db)
    assert (syn.ports[0], len(syn.ports), udp.ports[0], len(udp.ports)) == (5001, 100, 1, 100)


def test_scan_without_ports_is_skipped_aloud(capsys):
    """Jak w nmapie: -sS -sU z samymi portami TCP to skan TCP i ostrzeżenie."""
    assert _summary(scans("-sS", "-sU", "-p", "T:80")) == [(ScanType.SYN, [80])]
    assert "pomijam -sU, bo nie podano portów UDP" in capsys.readouterr().err
    with pytest.raises(PortSpecError, match="żadnego portu UDP"):
        scans("-sU", "-p", "T:80")


def test_excluded_ports_follow_the_same_prefixes():
    found = scans("-sS", "-sU", "-p", "50-55", "--exclude-ports", "U:53-,T:-52")
    assert _summary(found) == [(ScanType.SYN, [53, 54, 55]), (ScanType.UDP, [50, 51, 52])]


def test_scanflags_do_not_apply_to_udp():
    with pytest.raises(UsageError, match="scanflags"):
        scans("-sU", "--scanflags", "SYN")
    syn, udp = scans("-sS", "-sU", "--scanflags", "FIN")
    assert syn.tcp_flags == TcpFlags.FIN


def test_max_scan_delay_covers_udp():
    """Szablony -T skracają tylko przerwy TCP: UDP bez nich gubi odpowiedzi ICMP."""
    syn, udp = scans("-sS", "-sU", "-T4", "-p", "53")
    assert (syn.effective_max_scan_delay_s(), udp.effective_max_scan_delay_s()) == (0.01, 1.0)
    syn, udp = scans("-sS", "-sU", "-T4", "-p", "53", "--max-scan-delay", "20ms")
    assert (syn.effective_max_scan_delay_s(), udp.effective_max_scan_delay_s()) == (0.02, 0.02)


def test_udp_ping_option():
    plan = build_plan(_args(["-PU", "-PU53,161", "-PE", "10.0.0.1"]))
    assert plan.ping_probes == (
        PingProbe(PingKind.UDP, 40125), PingProbe(PingKind.UDP, 53), PingProbe(PingKind.UDP, 161),
        PingProbe(PingKind.ECHO),
    )


def test_defeat_icmp_ratelimit_option():
    assert scans("-sU", "-p", "53", "--defeat-icmp-ratelimit")[0].defeat_icmp_ratelimit
    assert not scans("-sU", "-p", "53")[0].defeat_icmp_ratelimit


def test_slow_udp_target_is_explained_once(capsys):
    """Bez tego kwadrans ciszy wygląda jak zawieszony program."""
    notice = scans("-sU", "-p", "1-1000")[0].on_slow
    notice("192.0.2.1", 12, 12.4)                 # nie warto o tym mówić
    assert capsys.readouterr().err == ""
    notice("192.0.2.1", 960, 979.0)
    notice("192.0.2.2", 990, 1000.0)
    err = capsys.readouterr().err
    assert err.count("pynmap:") == 1
    assert "192.0.2.1 odpowiada" in err and "Zostało portów: 960, czyli ok. 16 min" in err
    assert "--defeat-icmp-ratelimit" in err
    notice = scans("-sU", "-p", "1-1000")[0].on_slow
    notice("192.0.2.1", 44, 45.2)
    assert "ok. 45 s" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Wykrywanie usług
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("options, intensity", [
    ([], 7), (["--version-intensity", "4"], 4), (["--version-light"], 2), (["--version-all"], 9),
])
def test_version_options(options, intensity):
    version = build_plan(_args(["-sV", *options, "10.0.0.1"])).version
    assert (version.intensity, version.all_ports, version.trace) == (intensity, False, None)
    assert build_plan(_args(["10.0.0.1"])).version is None


def test_version_trace_goes_to_stderr(capsys):
    version = build_plan(_args(["-sV", "--allports", "--version-trace", "10.0.0.1"])).version
    assert version.all_ports
    version.trace("wysyłam NULL")
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "wysyłam NULL\n")


@pytest.mark.parametrize("option", ["--versiondb", "--versiondb-add"])
def test_broken_probe_file_stops_before_the_scan(option, tmp_path, capsys):
    path = tmp_path / "sondy"
    path.write_text("Probe TCP Get q|GET|\nmatch http m|(|\n", encoding="utf-8")
    assert main(["-sV", option, str(path), "-p", "80", "127.0.0.1"]) == 2
    captured = capsys.readouterr()
    assert "wiersz 2: niepoprawny wzorzec" in captured.err and captured.out == ""


def test_version_detection_from_end_to_end(tmp_path, capsys):
    """Cały program: skan portu, rozmowa z usługą, tabela, XML i JSON."""
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def serve():
        while True:
            try:
                client, _address = server.accept()
            except OSError:
                return
            # samo sprawdzenie portu (-sT) kończy się zerwaniem połączenia
            with client, contextlib.suppress(OSError):
                client.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
                client.recv(100)

    threading.Thread(target=serve, daemon=True).start()
    try:
        assert main(["-sT", "-sV", "-n", "-T4", "-p", str(port), "-oX", str(tmp_path / "x"),
                     "-oJ", str(tmp_path / "j"), "127.0.0.1"]) == 0
    finally:
        server.close()
    row = next(line for line in capsys.readouterr().out.splitlines() if f"{port}/tcp" in line)
    assert row.split(None, 3)[3].startswith("OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 (Ubuntu Linux; ")
    assert 'product="OpenSSH"' in (tmp_path / "x").read_text(encoding="utf-8")
    found, = json.loads((tmp_path / "j").read_text(encoding="utf-8"))["hosts"][0]["ports"]
    assert (found["service"], found["version"]["product"]) == ("ssh", "OpenSSH")


# ---------------------------------------------------------------------------
# Skrypty
# ---------------------------------------------------------------------------


def _scripts(*argv):
    return build_plan(_args([*argv, "10.0.0.1"])).scripts


@pytest.mark.parametrize("options, names", [
    (["-sC"], None), (["-A"], None), (["--script", "default"], None),
    (["--script", "banner"], ["banner"]), (["--script=banner,ftp-anon"], ["banner", "ftp-anon"]),
    (["--script", "banner", "--script", "ftp-anon"], ["banner", "ftp-anon"]),
])
def test_script_selection(options, names):
    chosen = [script.id for script in _scripts(*options).scripts]
    assert chosen == names if names else {"http-title", "ssl-cert"} < set(chosen) and "banner" not in chosen


def test_default_scripts_together_with_chosen_ones():
    chosen = {script.id: script.by_name for script in _scripts("-sC", "--script", "+banner").scripts}
    assert chosen["banner"] is True and chosen["http-title"] is False


def test_no_scripts_unless_asked():
    assert _scripts() is None and _scripts("-sV") is None


def test_aggressive_scan_is_everything_at_once(monkeypatch, capsys):
    monkeypatch.setattr("pynmap.cli.raw_problem", lambda: None)
    plan = build_plan(_args(["-A", "10.0.0.1"]))
    assert plan.version and plan.os and plan.scripts and plan.traceroute

    monkeypatch.setattr("pynmap.cli.raw_problem", lambda: "brakuje uprawnień")
    assert main(["-A", "-sT", "-Pn", "-n", "-p", "1", "127.0.0.1"]) == 0
    assert "pomijam -O: brakuje uprawnień" in capsys.readouterr().err


def test_script_arguments(tmp_path):
    """Plik i kilka opcji naraz. Wiersz poleceń wygrywa z plikiem."""
    path = tmp_path / "argumenty"
    path.write_text('a=1,b=plik,c="ąę"\n', encoding="utf-8")
    options = _scripts("-sC", "--script-args-file", str(path), "--script-args", "b=2", "--script-args", "d")
    assert options.arguments == {"a": "1", "b": "2", "c": "ąę", "d": True}


@pytest.mark.parametrize("options, seconds", [
    ([], 120), (["--script-timeout", "30s"], 30), (["--script-timeout", "0"], 0)])
def test_script_timeout(options, seconds):
    assert _scripts("-sC", *options).timeout_s == seconds


@pytest.mark.parametrize("options, verbose, debug", [([], 0, False), (["-v"], 1, False), (["-d"], 1, True)])
def test_script_verbosity(options, verbose, debug):
    found = _scripts("-sC", *options)
    assert (found.verbose, found.debug) == (verbose, debug)


@pytest.mark.parametrize("option", ["--script-trace", "--packet-trace"])
def test_script_trace_goes_to_stderr(option, capsys):
    assert _scripts("-sC").trace is None
    _scripts("-sC", option).trace("http-title 10.0.0.1 80/tcp: > GET /")
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "http-title 10.0.0.1 80/tcp: > GET /\n")


@pytest.mark.parametrize("options, message", [
    (["--script", "nieznany"], "'nieznany' nie pasuje do żadnego skryptu"),
    (["--script", "default and"], "niedokończone wyrażenie"),
    (["-sC", "--script-args", "a={"], "--script-args"),
    (["-sC", "--script-args-file", "/nie/ma"], "--script-args-file"),
    (["--script-help", "nieznany"], "nie pasuje do żadnego"),
])
def test_script_mistakes_stop_before_the_scan(options, message, capsys):
    assert main([*options, "-p", "1", "127.0.0.1"]) == 2
    captured = capsys.readouterr()
    assert message in captured.err and captured.out == ""


def test_script_help(capsys):
    assert main(["--script-help", "http-title,banner"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("banner\nKategorie: discovery safe\n  Pierwsze słowa")
    assert "http-title\nKategorie: default discovery safe\n  Tytuł strony WWW.\n\n  Argumenty:" in out


def test_scripts_from_end_to_end(tmp_path, servers, capsys):
    """Cały program z własnym skryptem z pliku: tabela, XML, JSON i ślad rozmowy."""
    async def weather(say, listen):
        if await listen() == b"WERSJA\n":
            await say(b"2.1\n")

    port = servers.tcp(weather)
    script = tmp_path / "stacja-pogody.py"
    script.write_text(textwrap.dedent(f'''
        """Wersja stacji pogodowej."""
        from pynmap.scripting import port_or_service

        CATEGORIES = ("discovery", "safe")
        portrule = port_or_service({port})


        async def action(host, port, net):
            answer = await net.ask(b"WERSJA\\n")
            return {{"version": answer.decode().strip()}}
    '''), encoding="utf-8")
    assert main(["-sT", "-n", "-Pn", "-p", str(port), "--script", str(script), "--script-trace",
                 "-oX", str(tmp_path / "x"), "-oJ", str(tmp_path / "j"), "127.0.0.1"]) == 0
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    row = next(n for n, line in enumerate(lines) if line.startswith(f"{port}/tcp"))
    assert lines[row + 1:row + 3] == ["| stacja-pogody: ", "|_  version: 2.1"]
    assert captured.err == (f"stacja-pogody 127.0.0.1 {port}/tcp: > WERSJA\\n (7 B)\n"
                            f"stacja-pogody 127.0.0.1 {port}/tcp: < 2.1\\n (4 B)\n")
    assert '<elem key="version">2.1</elem>' in (tmp_path / "x").read_text(encoding="utf-8")
    found, = json.loads((tmp_path / "j").read_text(encoding="utf-8"))["hosts"][0]["ports"]
    assert found["scripts"] == [
        {"id": "stacja-pogody", "output": "\n  version: 2.1", "data": {"version": "2.1"}}]


@pytest.mark.parametrize("options", [["-sL"], ["-sT", "-Pn", "-p", "1"]])
def test_ordinary_scan_does_not_wait_for_what_it_does_not_use(options):
    """asyncio i baza wzorców to 18 ms przy każdym uruchomieniu, także bez -sV i skryptów."""
    code = (f"import sys; from pynmap.cli import main; main([*{options}, '-n', '127.0.0.1']); "
            "sys.exit(sum(name in sys.modules for name in "
            "('asyncio', 'ssl', 'pynmap.service_probes', 'pynmap.script_engine')))")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def test_stats_every(capsys):
    assert main(["-sT", "-Pn", "-n", "--stats-every", "300ms", "--max-rate", "100",
                 "-p", "1-100", "127.0.0.1"]) == 0
    captured = capsys.readouterr()
    assert "undergoing Connect Scan" in captured.err and "Timing: About" in captured.err
    assert "Stats" not in captured.out


@pytest.mark.parametrize("options, listens", [
    ([], True), (["--noninteractive"], False), (["-iL", "-"], False),
])
def test_who_listens_to_the_keyboard(options, listens, monkeypatch):
    """Przy `-iL -` z klawiatury przychodzą cele, więc nie wolno ich podjadać."""
    asked = []
    monkeypatch.setattr("pynmap.cli.keyboard", lambda: asked.append(1))
    progress = build_progress(_args([*options, "10.0.0.1"]))
    assert bool(asked) is listens
    assert (progress.every_s, progress.verbose) == (0.0, False)


# ---------------------------------------------------------------------------
# --traceroute
# ---------------------------------------------------------------------------


def test_traceroute_knows_the_scans_and_the_dns_choice():
    scans = (ScanOptions(ports=[80]),)
    assert build_plan(_args(["10.0.0.1"]), scans).traceroute is None
    options = build_plan(_args(["--traceroute", "-n", "10.0.0.1"]), scans).traceroute
    assert options.scans == scans and options.resolve is False
    assert build_plan(_args(["--traceroute", "10.0.0.1"]), scans).traceroute.resolve


def test_traceroute_works_with_ping_scan_but_not_with_list_scan(capsys):
    assert main(["-sn", "-Pn", "-n", "--traceroute", "127.0.0.1"]) == 0
    assert "TRACEROUTE" not in capsys.readouterr().out         # to przecież ten sam komputer
    assert main(["-sL", "--traceroute", "10.0.0.1"]) == 2
    assert "-sL niczego nie wysyła" in capsys.readouterr().err


def test_system_without_any_way_to_trace(monkeypatch, capsys):
    """Zamówione wprost to błąd, a przy -A reszta skanu ma sens i bez trasy."""
    monkeypatch.setattr("pynmap.route_probes.tracing_problem", lambda: "ten system nie umie")
    with pytest.raises(UsageError, match="ten system nie umie"):
        build_plan(_args(["--traceroute", "10.0.0.1"]))
    plan = build_plan(_args(["-A", "10.0.0.1"]))
    assert plan.traceroute is None and plan.scripts
    assert "pomijam --traceroute: ten system nie umie" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# -O
# ---------------------------------------------------------------------------


@pytest.fixture
def raw_access(monkeypatch):
    monkeypatch.setattr("pynmap.cli.raw_problem", lambda: None)


def test_os_detection_options(raw_access):
    assert build_plan(_args(["10.0.0.1"])).os is None
    options = build_plan(_args(["-O", "10.0.0.1"])).os
    assert (options.max_tries, options.guess, options.only_promising) == (5, False, False)
    assert options.database.references
    for guess in ("--osscan-guess", "--fuzzy"):
        options = build_plan(_args(["-O", guess, "--osscan-limit", "--max-os-tries", "1", "10.0.0.1"])).os
        assert (options.max_tries, options.guess, options.only_promising) == (1, True, True)


@pytest.mark.parametrize("tries", ["0", "51", "dużo"])
def test_wrong_number_of_tries(tries, capsys):
    with pytest.raises(SystemExit):
        _args(["-O", "--max-os-tries", tries, "10.0.0.1"])
    assert "--max-os-tries" in capsys.readouterr().err


def test_os_detection_needs_raw_packets(monkeypatch, capsys):
    monkeypatch.setattr("pynmap.cli.raw_problem", lambda: "brakuje uprawnień")
    assert main(["-O", "-p", "1", "127.0.0.1"]) == 1
    captured = capsys.readouterr()
    assert "-O nie zadziała, bo brakuje uprawnień" in captured.err and not captured.out


@pytest.mark.parametrize("option", ["--osdb", "--osdb-add"])
def test_broken_fingerprint_file_stops_before_the_scan(option, tmp_path, raw_access, capsys):
    path = tmp_path / "odciski"
    path.write_text("MatchPoints\nT5(R=100)\n\nFingerprint Mój router\nT5(R=Y%W=[)\n", encoding="utf-8")
    assert main(["-O", option, str(path), "-p", "1", "127.0.0.1"]) == 2
    captured = capsys.readouterr()
    assert f"{path}:4: niedomknięty nawias w W" in captured.err and not captured.out
    assert main(["-O", option, str(tmp_path / "nie ma"), "-p", "1", "127.0.0.1"]) == 2
    assert "nie ma" in capsys.readouterr().err


def test_own_fingerprints_come_first(tmp_path, raw_access):
    for name in "AB":
        (tmp_path / name).write_text(f"Fingerprint {name}\nT5(R=N)\n", encoding="utf-8")
    options = [f"--osdb-add={tmp_path / name}" for name in "AB"]
    names = [entry.name for entry in build_plan(_args(["-O", *options, "10.0.0.1"])).os.database.references]
    assert names[:2] == ["A", "B"] and len(names) > 2
