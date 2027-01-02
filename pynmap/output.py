"""
Formaty wyników — odpowiednik output.cc.

    ekran i -oN   tabela dla człowieka, układ jak w nmapie
    -oG           jedna linia na fakt, do grep/awk
    -oX           XML nmapa: czytają go ndiff, Metasploit, python-libnmap
    -oJ           JSON (własne rozszerzenie)

Każdy format ma trzy metody: begin(), host() i end(). Wyniki zapisujemy
w miarę, jak hosty się kończą, więc przerwany skan zostawia to, co już wie.
"""

from __future__ import annotations

import json
import math
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from itertools import compress, groupby
from typing import TYPE_CHECKING, NamedTuple

from .constants import PortState, Protocol, Reason
from .engine import HostReport, ScanReport
from .ports import PortResult, ScriptResult, as_text, format_port_ranges
from .services import ServiceDB, ServiceInfo
from .vendors import mac_vendor

if TYPE_CHECKING:
    from .os_db import Match
    from .os_report import OsReport
    from .traceroute import Hop, Route

VERSION = "0.9.0"
TOOL = "pynmap-basic"
PROJECT_URL = "https://github.com/damiantomczyszyn/pynmap-basic"

# Ile portów w jednym stanie wystarcza, by nmap zwinął je do "Not shown: ...".
# Każde -v podnosi próg o tyle samo, a -d o dwadzieścia razy tyle.
IGNORE_STATE_THRESHOLD = 25

# -sV: ile nierozpoznanych odpowiedzi pokazać i ile znaków każdej (-v: więcej)
MAX_UNKNOWN_REPLIES = 8
UNKNOWN_REPLY_CHARS = 100

# Stany, które --open zostawia: port jest otwarty albo może być otwarty
POSSIBLY_OPEN = frozenset(
    {PortState.OPEN, PortState.OPEN_FILTERED, PortState.UNFILTERED}
)


class Hidden(NamedTuple):
    """Zwinięte porty o tym samym stanie, powodzie i protokole."""

    state: PortState
    reason: Reason
    protocol: Protocol
    ports: list[int]


def split_results(
    results: list[PortResult],
    only_open: bool = False,
    threshold: int = IGNORE_STATE_THRESHOLD,
) -> tuple[list[PortResult], list[Hidden]]:
    """
    Dzieli porty na pokazywane i zwinięte — odpowiednik isIgnoredState().

    Zwijamy stan, w którym jest więcej portów niż próg (TCP i UDP razem);
    `open` nigdy. Z --open zwijamy też wszystko, co na pewno nie jest otwarte.

    Zwinięte porty są pogrupowane, od najliczniejszych.
    """
    counts = Counter(result.state for result in results)
    ignored = {
        state for state, count in counts.items()
        if state is not PortState.OPEN
        and (count > threshold or (only_open and state not in POSSIBLY_OPEN))
    }
    shown = [result for result in results if result.state not in ignored]

    groups: dict[tuple, list[int]] = defaultdict(list)
    for result in results:
        if result.state in ignored:
            groups[result.state, result.reason, result.protocol].append(result.port)
    hidden = [Hidden(*key, ports) for key, ports in groups.items()]
    hidden.sort(key=lambda g: (-counts[g.state], str(g.state), -len(g.ports)))
    return shown, hidden


def has_possibly_open_port(host: HostReport) -> bool:
    return any(
        result.state in POSSIBLY_OPEN
        for ports in host.portlists for result in ports.results.values()
    )


def _plural(count: int, word: str, suffix: str = "s") -> str:
    return f"{count} {word}{'' if count == 1 else suffix}"


def _summary(report: ScanReport) -> str:
    return (
        f"{_plural(report.hosts_total, 'IP address', 'es')} "
        f"({_plural(report.hosts_up, 'host')} up) scanned in {report.elapsed_s:.2f} seconds"
    )


def _latency(host: HostReport) -> str:
    """
    Wygładzony RTT hosta (srtt), ten sam, z którego silnik liczy timeouty.

    Dwie cyfry znaczące, jak w nmapie: przy stałej liczbie miejsc po kropce
    każdy host w sieci lokalnej miałby "0.0001s".
    """
    if not host.srtt_us:
        return ""
    seconds = host.srtt_us / 1_000_000.0
    decimals = max(0, 1 - math.floor(math.log10(seconds)))
    return f" ({seconds:.{decimals}f}s latency)"


def _partial_scan_note(host: HostReport) -> str:
    """
    Zdanie mówiące, że wynik hosta jest NIEPEŁNY.

    Bez tego częściowy raport wyglądałby jak kompletny — a to gorsze niż
    brak raportu, bo nie da się odróżnić "port zamknięty" od "nie zdążyliśmy
    go zbadać".
    """
    progress = f"zmierzono {_measured(host)} z {host.ports_requested} portów."
    if host.timed_out:
        return f"Host timeout; {progress}"
    if host.skip_reason:
        return f"Skan przerwany ({host.skip_reason}); {progress}"
    return ""


def _measured(host: HostReport) -> int:
    return sum(len(ports.results) for ports in host.portlists)


class _Format:
    """Wspólne ustawienia. Metody zwracają tekst zakończony znakiem nowej linii."""

    def __init__(
        self,
        services: ServiceDB,
        only_open: bool = False,
        show_reason: bool = False,
        versions: bool = False,
        verbose: int = 0,
        debug: int = 0,
    ):
        self.services = services
        self.only_open = only_open
        self.show_reason = show_reason
        self.versions = versions            # czy było -sV
        self.verbose = verbose
        self.debug = debug
        self.threshold = IGNORE_STATE_THRESHOLD * (1 + verbose + 20 * debug)

    def begin(self, report: ScanReport) -> str:
        return ""

    def host(self, host: HostReport) -> str:
        raise NotImplementedError

    def end(self, report: ScanReport) -> str:
        return ""

    def _split(self, host: HostReport) -> tuple[list[PortResult], list[Hidden]]:
        return split_results(host.results, self.only_open, self.threshold)

    def _service_name(self, result: PortResult) -> str | None:
        """Nazwa od samej usługi, a gdy się nie przedstawiła, to z numeru portu."""
        known = result.service.name if result.service else None
        return known or self.services.lookup(result.port, result.protocol)

    def _service_label(self, result: PortResult) -> str:
        """Jak w nmapie: "ssh", "ssl/http", a "http?" znaczy, że zgadujemy z numeru portu."""
        name = self._service_name(result) or "unknown"
        info = result.service
        if (
            self.versions and result.state is PortState.OPEN and name != "unknown"
            and not (info and info.recognised)
        ):
            name += "?"
        return f"ssl/{name}" if info and info.tls else name

    def _omit(self, host: HostReport) -> bool:
        """Czy nmap w ogóle nie wspomniałby o tym hoście."""
        if host.listed or host.skip_reason or host.timed_out:
            return False
        if not host.host_up:
            return not self.verbose or self.only_open
        return self.only_open and bool(host.portlists) and not has_possibly_open_port(host)


# ---------------------------------------------------------------------------
# Ekran i -oN
# ---------------------------------------------------------------------------


class NormalFormat(_Format):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # początek trasy (kolejne adresy) -> host, przy którym już ją pokazaliśmy
        self._shown_routes: dict[tuple[str | None, ...], str] = {}

    def begin(self, report: ScanReport) -> str:
        started = time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(report.started_at))
        return f"Starting {TOOL} {VERSION} ( {PROJECT_URL} ) at {started}\n"

    def host(self, host: HostReport) -> str:
        if self._omit(host):
            return ""
        name = host.target.display_name
        if host.listed:
            return f"{TOOL} scan report for {name}\n"
        if not host.host_up:
            if host.skip_reason:
                return f"Skipping {name} ({host.skip_reason})\n"
            why = f", received {host.target.up_reason}" if self.show_reason else ""
            return f"{TOOL} scan report for {name} [host down{why}]\n"

        lines = [f"{TOOL} scan report for {name}", self._status_line(host)]
        if host.target.other_addresses:
            lines.append(
                f"Other addresses for {host.target.hostname} (not scanned): "
                + " ".join(host.target.other_addresses)
            )
        note = _partial_scan_note(host)
        if note:
            lines.append(note)
        lines.extend(f"Uwaga: {note}." for note in host.notes)
        if host.portlists:
            lines.extend(self._ports(host))
            lines.extend(self._unknown_replies(host))
        if host.target.mac:
            vendor = mac_vendor(host.target.mac) or "Unknown"
            lines.append(f"MAC Address: {host.target.mac} ({vendor})")
        if host.os:
            lines.extend(self._system(host.os, _distance(host)))
        lines.extend(self._service_info(host))
        if host.scripts:
            lines += ["", "Host script results:", *_script_lines(host.scripts)]
        if host.route and host.route.hops:
            lines += self._route(host.route, host.target.ip)
        if host.portlists and self.verbose:
            lines.append(
                f"Sondy wysłane: {host.probes_sent}, odpowiedzi: "
                f"{host.replies_received}, czas: {host.elapsed_s:.2f} s"
            )
        if host.portlists or host.route:
            lines.append("")
        return "\n".join(lines) + "\n"

    def _status_line(self, host: HostReport) -> str:
        reason = ""
        if self.show_reason:
            ttl = f" ttl {host.target.up_reason_ttl}" if host.target.up_reason_ttl else ""
            reason = f", received {host.target.up_reason}{ttl}"
        return f"Host is up{reason}{_latency(host)}."

    def _ports(self, host: HostReport) -> list[str]:
        shown, hidden = self._split(host)
        lines = []
        if not shown:
            lines.append(
                f"All {_measured(host)} scanned ports on "
                f"{host.target.display_name} are in ignored states."
            )
        if hidden:
            totals = Counter()
            for group in hidden:
                totals[group.state] += len(group.ports)
            lines.append("Not shown: " + ", ".join(
                f"{len(group.ports)} {group.state} {group.protocol} "
                f"port{'' if totals[group.state] == 1 else 's'} ({group.reason})"
                for group in hidden
            ))
        if shown:
            rows = [["PORT", "STATE", "SERVICE", "REASON", "VERSION"]]
            for result in shown:
                ttl = f" ttl {result.reason_ttl}" if result.reason_ttl else ""
                rows.append([
                    f"{result.port}/{result.protocol}", str(result.state),
                    self._service_label(result), f"{result.reason}{ttl}",
                    result.service.full_version() if result.service else "",
                ])
            wanted = [True, True, True, self.show_reason, self.versions]
            header, *table = _table([list(compress(row, wanted)) for row in rows])
            lines.append(header)
            for line, result in zip(table, shown, strict=True):
                lines += [line, *_script_lines(result.scripts)]
        return lines

    def _unknown_replies(self, host: HostReport) -> list[str]:
        """
        Co powiedziały usługi, których nikt nie rozpoznał.

        nmap prosi w tym miejscu o przysłanie "odcisku". Tu odpowiedź jest zapisana
        tak, żeby dało się z niej zrobić własny wzorzec dla --versiondb-add.
        """
        found = [
            (result, *result.service.unknown_reply) for result in host.results
            if result.service and result.service.unknown_reply
        ]
        if not found:
            return []
        lines = ["Odpowiedzi, których baza wzorców nie zna:"]
        for result, probe, reply in found[:MAX_UNKNOWN_REPLIES]:
            limit = UNKNOWN_REPLY_CHARS * (1 + 3 * self.verbose)
            lines.append(f"  {result.port}/{result.protocol} na {probe}: "
                         f"{_as_pattern(reply[:limit])}{'...' if len(reply) > limit else ''}")
        if len(found) > MAX_UNKNOWN_REPLIES:
            lines.append(f"  ... i {len(found) - MAX_UNKNOWN_REPLIES} dalszych")
        return lines

    def _system(self, found: OsReport, distance: int | None) -> list[str]:
        """Wynik -O, słowo w słowo jak w nmapie."""
        ports, lines = found.ports, []
        print_fingerprint = self.verbose > 1 or self.debug
        if (ports.open_tcp is None or not ports.closed_tcp_is_known) and not found.is_ambiguous:
            lines.append("Warning: OSScan results may be unreliable because we could not find "
                         "at least 1 open and 1 closed port")
        if found.problems and not (found.perfect or found.is_ambiguous) and (
                print_fingerprint or not found.guesses):
            lines.append(f"OS fingerprint not ideal because: {'; '.join(found.problems)}")

        if found.perfect or found.shows_guesses:
            lines += self._system_kind(found)
        if found.is_ambiguous:
            lines.append("Too many fingerprints match this host to give specific OS details")
        elif found.perfect:
            names = ", ".join(match.reference.name for match in found.perfect)
            lines.append(f"OS details: {names}")
        else:
            if found.shows_guesses and found.guesses:
                names = ", ".join(f"{match.reference.name} ({_percent(match.accuracy)}%)"
                                  for match in found.guesses)
                lines.append(f"Aggressive OS guesses: {names}")
            what = "No exact OS matches for host" if found.guesses else "No OS matches for host"
            if found.problems:
                lines.append(f"{what} (test conditions non-ideal)." if found.guesses else what)
            else:
                print_fingerprint = True
                hint = "" if found.shows_guesses or not found.guesses \
                    else "Podobne pokaże --osscan-guess. "
                lines.append(f"{what}. {hint}Jeśli wiesz, co to za system, dopisz go do własnej "
                             "bazy (--osdb-add):")
        if print_fingerprint:
            lines += ["TCP/IP fingerprint:", *found.fingerprint_text(VERSION), ""]
        return lines + self._system_counters(found, distance)

    @staticmethod
    def _system_kind(found: OsReport) -> list[str]:
        """Rodzaj urządzenia i systemu, wspólny dla wszystkich dopasowań."""
        lines = []
        if found.devices:
            lines.append(f"Device type: {'|'.join(found.devices)}")
        if found.families:
            guessing = "" if found.perfect else " (JUST GUESSING)"
            names = ", ".join(name if found.perfect else f"{name} ({_percent(accuracy)}%)"
                              for name, accuracy in found.families)
            lines.append(f"Running{guessing}: {names}")
        if found.cpes:
            lines.append(f"OS CPE: {' '.join(found.cpes)}")
        return lines

    def _system_counters(self, found: OsReport, distance: int | None) -> list[str]:
        """Co widać po licznikach celu. Wszystko poza odległością tylko z -v albo -d."""
        attempt, lines = found.best, []
        counters, wordy = attempt.counters, self.verbose or self.debug
        uptime = counters.uptime_s()
        if wordy and uptime is not None:
            lines.append(f"Uptime guess: {uptime / 86400:.3f} days "
                         f"(since {time.ctime(attempt.last_boot)})")
        if distance is not None:
            lines.append(f"Network Distance: {_plural(distance, 'hop')}")
        if wordy and attempt.sequence_index is not None:
            lines.append(f"TCP Sequence Prediction: Difficulty={attempt.sequence_index} "
                         f"({attempt.difficulty})")
        if wordy and counters.ip_id_name:
            lines.append(f"IP ID Sequence Generation: {counters.ip_id_name}")
        return lines

    def _route(self, route: Route, ip: str) -> list[str]:
        """Tabela skoków. Początek wspólny z hostem pokazanym wcześniej zastępuje odnośnik."""
        hops, rows = route.hops, [["HOP", "RTT", "ADDRESS"]]
        shared, other = self._shared_hops(hops, ip)
        if self.debug:
            shared = 0
        for silent, run in groupby(hops[shared:], key=lambda hop: hop.address is None):
            run = list(run)
            if silent and not self.debug:
                rows.append([str(run[0].ttl), f"... {run[-1].ttl}" if run[1:] else "...", ""])
                continue
            for hop in run:
                name = f"{hop.name} ({hop.address})" if hop.name else hop.address or ""
                rows.append([str(hop.ttl), "..." if silent else _rtt(hop, " ms"), name])

        question = route.question
        using = ""
        if question:
            icmp = "58/ipv6-icmp" if ":" in ip else "1/icmp"
            using = f" (using port {question.port}/{question.protocol})" if question.port \
                else f" (using proto {icmp})"
        header, *table = _table(rows)
        lines = ["", f"TRACEROUTE{using}", header]
        if shared:
            what = f"Hops 1-{shared} are" if shared > 1 else "Hop 1 is"
            lines.append(f"-   {what} the same as for {other}")
        lines += table
        if route.stopped_by:
            lines.append(f"Dalej nie ma drogi: {hops[-1].address} odpowiada {route.stopped_by}.")
        return lines

    def _shared_hops(self, hops: list[Hop], ip: str) -> tuple[int, str]:
        """Ile pierwszych skoków jest takich samych jak u kogoś wyżej w raporcie i u kogo."""
        addresses = tuple(hop.address for hop in hops)
        shared, other = 0, ""
        for length, address in enumerate(addresses, 1):
            if address in (None, ip):
                continue                         # milczenie niczego nie mówi, a cel ma swój wiersz
            first = self._shown_routes.setdefault(addresses[:length], ip)
            if first != ip:
                shared, other = length, first
        return shared, other

    @staticmethod
    def _service_info(host: HostReport) -> list[str]:
        """Co usługi zdradziły o całej maszynie."""
        found: dict[str, dict[str, None]] = {"Host": {}, "OS": {}, "Device": {}, "CPE": {}}
        for result in host.results:
            info = result.service
            if info is None or result.state is not PortState.OPEN:
                continue
            if info.hostname and info.hostname.lower() != (host.target.name or "").lower():
                found["Host"].setdefault(info.hostname)
            if info.ostype:
                found["OS"].setdefault(info.ostype)
            if info.devicetype:
                found["Device"].setdefault(info.devicetype)
            for cpe in info.cpe:
                if not cpe.startswith("cpe:/a"):      # aplikacja dotyczy portu, nie maszyny
                    found["CPE"].setdefault(cpe)
        parts = [
            f"{name}{'s' if len(values) > 1 and name != 'CPE' else ''}: {', '.join(values)}"
            for name, values in found.items() if values
        ]
        return [f"Service Info: {'; '.join(parts)}"] if parts else []

    def end(self, report: ScanReport) -> str:
        text = ""
        if report.hosts_total == 1 and not report.hosts_up and report.pinged:
            text = (
                "Note: Host seems down. If it is really up, but blocking our "
                "ping probes, try -Pn\n"
            )
        return f"{text}{TOOL} done: {_summary(report)}\n"


def _distance(host: HostReport) -> int | None:
    """Ile skoków do celu: mówi to -O, a gdy się nie dowie, to trasa."""
    if host.os.distance is not None:
        return host.os.distance
    hops = host.route.hops if host.route else []
    return len(hops) if hops and hops[-1].address == host.target.ip else None


def _percent(accuracy: float) -> int:
    """Zawsze w dół, żeby 100% znaczyło idealne dopasowanie."""
    return int(accuracy * 100)


def _rtt(hop: Hop, unit: str = "") -> str:
    return "--" if hop.rtt_ms is None else f"{hop.rtt_ms:.2f}{unit}"


def _as_pattern(reply: bytes) -> str:
    r"""Bajty zapisane jak we wzorcu z pliku sond: HTTP/1\.0 200 OK\r\n."""
    names = {0: r"\0", 9: r"\t", 10: r"\n", 13: r"\r"}
    return "".join(
        names.get(byte) or (
            f"\\x{byte:02x}" if not 0x20 <= byte < 0x7F
            else f"\\{byte:c}" if chr(byte) in r"\.+*?()[]{}|^$" else chr(byte)
        ) for byte in reply
    )


def _script_lines(scripts: tuple[ScriptResult, ...]) -> list[str]:
    """Wynik skryptu poprzedza "| ", a jego ostatni wiersz "|_"."""
    lines = []
    for result in scripts:
        *first, last = _visible(f"{result.id}: {result.output}".removesuffix("\n")).split("\n")
        lines += [*(f"| {line}" for line in first), f"|_{last}"]
    return lines


def _visible(text: str) -> str:
    """Skrypt cytuje obcy serwer, więc znaki sterujące pokazujemy, zamiast wykonywać."""
    def shown(ch: str) -> str:
        if ch in "\t\n" or ch.isprintable():
            return ch
        if ch.isspace() and ch > "\x9f":              # np. twarda spacja z tytułu strony
            return " "
        return f"\\x{ord(ch):02X}" if ord(ch) < 256 else f"\\u{ord(ch):04X}"

    return "".join(map(shown, text))


def _table(rows: list[list[str]]) -> list[str]:
    widths = [max(map(len, column)) for column in zip(*rows, strict=True)]
    return [
        " ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    ]


# ---------------------------------------------------------------------------
# -oG
# ---------------------------------------------------------------------------


class GrepableFormat(_Format):
    """
    Jeden fakt na wiersz, pola oddzielone tabulatorem.

    Status i porty są w osobnych wierszach, jak w nmapie, więc działa też
    klasyczne `awk '/Up$/{print $2}'`.
    """

    def begin(self, report: ScanReport) -> str:
        text = (
            f"# {TOOL} {VERSION} scan initiated {time.ctime(report.started_at)} "
            f"as: {report.command_line}\n"
        )
        if self.verbose:
            ports = {protocol: [] for protocol in Protocol}
            ports.update((scan_type.protocol, found) for scan_type, found in report.scans)
            counts = " ".join(
                f"{protocol.value.upper()}({len(found)};{format_port_ranges(found)})"
                for protocol, found in ports.items()
            )
            text += f"# Ports scanned: {counts} SCTP(0;) PROTOCOLS(0;)\n"
        return text

    def host(self, host: HostReport) -> str:
        if self._omit(host):
            return ""
        prefix = f"Host: {host.target.ip} ({host.target.name or ''})\t"
        lines = [f"{prefix}Status: {self._status(host)}"]
        if host.portlists and host.host_up:
            shown, hidden = self._split(host)
            ports = ", ".join(map(self._port, shown))
            line = f"{prefix}Ports: {ports}"
            states = {group.state for group in hidden}
            if len(states) == 1:   # format mieści tylko jeden zwinięty stan
                count = sum(len(group.ports) for group in hidden)
                line += f"\tIgnored State: {states.pop()} ({count})"
            lines.append(line + self._system(host.os))
        return "\n".join(lines) + "\n"

    @staticmethod
    def _system(found: OsReport | None) -> str:
        """Tylko pewne wyniki -O: zgadywania ten format nie ma jak oznaczyć."""
        if found is None:
            return ""
        fields = {
            "OS": "|".join(match.reference.name for match in found.candidates if match.is_perfect),
            "Seq Index": found.best.sequence_index,
            "IP ID Seq": found.best.counters.ip_id_name,
        }
        return "".join(f"\t{name}: {value}" for name, value in fields.items()
                       if value not in ("", None))

    def _port(self, result: PortResult) -> str:
        """Ukośnik rozdziela pola, więc w nazwie i wersji zastępuje go kreska."""
        known = self._service_name(result) or (result.service and result.service.tls)
        name = self._service_label(result).replace("/", "|") if known else ""
        version = result.service.full_version().replace("/", "|") if result.service else ""
        return f"{result.port}/{result.state}/{result.protocol}//{name}//{version}/"

    @staticmethod
    def _status(host: HostReport) -> str:
        """Parser nie ma innego sposobu, żeby poznać, że lista portów jest niepełna."""
        if host.listed:
            return "Unknown"
        if host.timed_out:
            return "Timeout"
        if host.skip_reason:
            return "Aborted" if host.host_up else "Skipped"
        return "Up" if host.host_up else "Down"

    def end(self, report: ScanReport) -> str:
        return f"# {TOOL} done at {time.ctime()} -- {_summary(report)}\n"


# ---------------------------------------------------------------------------
# -oX
# ---------------------------------------------------------------------------


# Własne, bo xml.sax.saxutils wczytuje przy okazji urllib, ssl i email: 20 ms na każdy start
_IN_TEXT = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;"})
_IN_ATTRIBUTE = _IN_TEXT | str.maketrans({'"': "&quot;", "\n": "&#xa;", "\r": "&#xd;", "\t": "&#x9;"})


def _element(tag: str, content: str | None = None, /, **attributes) -> str:
    """Element XML. Atrybuty o wartości None pomija."""
    attrs = "".join(
        f' {key}="{_xml_safe(str(value)).translate(_IN_ATTRIBUTE)}"'
        for key, value in attributes.items() if value is not None
    )
    return f"<{tag}{attrs}/>" if content is None else f"<{tag}{attrs}>{content}</{tag}>"


def _hex_list(numbers: Iterable[int]) -> str:
    return ",".join(f"{number:X}" for number in numbers)


def _escape(text: str) -> str:
    """Tekst między znacznikami."""
    return _xml_safe(text).translate(_IN_TEXT)


def _xml_safe(text: str) -> str:
    """XML 1.0 nie dopuszcza znaków sterujących ani U+FFFE i U+FFFF, nawet w postaci encji."""
    return "".join(ch if ch in "\t\n\r" or ch >= " " and ch not in "\ufffe\uffff" else "?"
                   for ch in text)


def _script_element(result: ScriptResult) -> str:
    return _element("script", _data_elements(result.data) or None, id=result.id,
                    output=result.output)


def _data_elements(value: object) -> str:
    """Dane ze skryptu jako <table> i <elem>, jak w XML-u nmapa."""
    if not isinstance(value, (dict, list)):
        return ""
    items = value.items() if isinstance(value, dict) else ((None, item) for item in value)
    return "".join(
        _element("table", "\n" + _data_elements(item), key=name) + "\n"
        if isinstance(item, (dict, list))
        else _element("elem", _escape(as_text(item)), key=name) + "\n"
        for name, item in items
    )


class XmlFormat(_Format):
    """
    Schemat z nmap.dtd. Jedyna różnica to scanner="pynmap-basic": podszywanie
    się pod nmapa myliłoby każdego, kto później analizuje te pliki.
    """

    def begin(self, report: ScanReport) -> str:
        # "--" nie może wystąpić w komentarzu XML
        command = _xml_safe(report.command_line).replace("--", "-&#45;")
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            "<!DOCTYPE nmaprun>",
            f"<!-- {TOOL} {VERSION} scan initiated {time.ctime(report.started_at)} "
            f"as: {command} -->",
            _element(
                "nmaprun", "", scanner=TOOL, args=report.command_line,
                start=int(report.started_at), startstr=time.ctime(report.started_at),
                version=VERSION, xmloutputversion="1.05",
            ).removesuffix("</nmaprun>"),
        ]
        for scan_type, ports in report.scans:
            lines.append(_element(
                "scaninfo", type=scan_type.value, protocol=scan_type.protocol,
                numservices=len(ports), services=format_port_ranges(ports),
            ))
        lines += [_element("verbose", level=self.verbose), _element("debugging", level=self.debug)]
        return "\n".join(lines) + "\n"

    def host(self, host: HostReport) -> str:
        if self._omit(host) or (host.skip_reason and not host.host_up):
            return ""
        target = host.target
        state = "unknown" if host.listed else "up" if host.host_up else "down"
        names = [
            _element("hostname", name=name, type=kind)
            for name, kind in ((target.hostname, "user"), (target.reverse_dns, "PTR")) if name
        ]
        parts = [
            _element("status", state=state, reason=target.up_reason,
                     reason_ttl=target.up_reason_ttl or 0),
            _element("address", addr=target.ip, addrtype="ipv6" if target.is_ipv6 else "ipv4"),
        ]
        if target.mac:
            parts.append(_element("address", addr=target.mac, addrtype="mac",
                                  vendor=mac_vendor(target.mac)))
        parts.append(_element("hostnames", "".join(f"\n{name}" for name in names) + "\n"))
        if host.portlists:
            parts.append(self._ports(host))
        if host.os:
            parts.extend(self._system(host.os, _distance(host)))
        if host.scripts:
            parts.append(_element("hostscript", "".join(map(_script_element, host.scripts))))
        if host.route and host.route.hops:
            parts.append(self._route(host.route))
        if host.rtt is not None and host.rtt.srtt >= 0:
            parts.append(_element("times", srtt=host.rtt.srtt, rttvar=host.rtt.rttvar,
                                  to=host.rtt.timeout))
        return _element(
            "host", "\n".join(parts) + "\n",
            starttime=int(host.started_at) if host.started_at else None,
            endtime=int(host.started_at + host.elapsed_s) if host.started_at else None,
            timedout="true" if host.timed_out else None,
        ) + "\n"

    def _system(self, found: OsReport, distance: int | None) -> Iterator[str]:
        """Elementy po -O, w kolejności z nmap.dtd."""
        ports, attempt = found.ports, found.best
        answered = attempt.fingerprint["U1"]["R"] == "Y"
        used = [
            _element("portused", state=state, proto=protocol, portid=port)
            for state, protocol, port, known in (
                ("open", "tcp", ports.open_tcp, ports.open_tcp is not None),
                ("closed", "tcp", ports.closed_tcp, ports.closed_tcp_is_known),
                ("closed", "udp", ports.closed_udp, answered),
            ) if known
        ]
        used += map(self._system_match, found.candidates)
        if self.verbose > 1 or self.debug or not (found.perfect or found.problems):
            text = "".join(f"{line}\n" for line in found.fingerprint_text(VERSION))
            used.append(_element("osfingerprint", fingerprint=text))
        yield _element("os", "\n".join(used) + "\n")

        counters = attempt.counters
        uptime = counters.uptime_s()
        if uptime is not None:
            yield _element("uptime", seconds=int(uptime), lastboot=time.ctime(attempt.last_boot))
        if distance is not None:
            yield _element("distance", value=distance)
        if attempt.sequence_index is not None:
            yield _element("tcpsequence", index=attempt.sequence_index,
                           difficulty=attempt.difficulty, values=_hex_list(counters.numbers))
        if counters.ip_id_name:
            yield _element("ipidsequence", **{"class": counters.ip_id_name},
                           values=_hex_list(counters.ip_ids))
            yield _element("tcptssequence", **{"class": counters.clock_name},
                           values=None if None in counters.stamps else _hex_list(counters.stamps))

    @staticmethod
    def _system_match(match: Match) -> str:
        accuracy = _percent(match.accuracy)
        kinds = "".join("\n" + _element(
            "osclass", "".join(_element("cpe", _escape(cpe)) for cpe in kind.cpes) or None,
            type=kind.device, vendor=kind.vendor, osfamily=kind.family,
            osgen=kind.generation or None, accuracy=accuracy,
        ) for kind in match.reference.classes)
        return _element("osmatch", kinds + "\n" if kinds else None, name=match.reference.name,
                        accuracy=accuracy, line=match.reference.line)

    @staticmethod
    def _route(route: Route) -> str:
        hops = "".join(
            "\n" + _element("hop", ttl=hop.ttl, ipaddr=hop.address, rtt=_rtt(hop), host=hop.name)
            for hop in route.hops if hop.address
        )
        return _element("trace", hops + "\n", port=route.question and route.question.port,
                        proto=route.question and route.question.protocol)

    def _ports(self, host: HostReport) -> str:
        shown, hidden = self._split(host)
        by_state: dict[PortState, list[Hidden]] = defaultdict(list)
        for group in hidden:
            by_state[group.state].append(group)
        lines = []
        for state, groups in by_state.items():
            reasons = "".join(
                "\n" + _element("extrareasons", reason=group.reason, count=len(group.ports),
                                proto=group.protocol, ports=format_port_ranges(group.ports))
                for group in groups
            )
            lines.append(_element("extraports", reasons + "\n", state=state,
                                  count=sum(len(group.ports) for group in groups)))
        for result in shown:
            lines.append(_element(
                "port",
                _element("state", state=result.state, reason=result.reason,
                         reason_ttl=result.reason_ttl or 0) + self._service(result)
                + "".join(map(_script_element, result.scripts)),
                protocol=result.protocol, portid=result.port,
            ))
        return _element("ports", "\n".join(lines) + "\n")

    def _service(self, result: PortResult) -> str:
        name = self._service_name(result)
        info = result.service or ServiceInfo(confidence=3)
        if not name and not info.tls and not info.unknown_reply:
            return ""
        return _element(
            "service", "".join(_element("cpe", _escape(cpe)) for cpe in info.cpe) or None,
            name=name or "unknown", product=info.product, version=info.version,
            extrainfo=info.extrainfo, hostname=info.hostname, ostype=info.ostype,
            devicetype=info.devicetype, tunnel="ssl" if info.tls else None,
            method="probed" if info.recognised else "table", conf=info.confidence,
        )

    def end(self, report: ScanReport) -> str:
        now = time.time()
        finished = _element(
            "finished", time=int(now), timestr=time.ctime(now),
            summary=f"{TOOL} done at {time.ctime(now)}; {_summary(report)}",
            elapsed=f"{report.elapsed_s:.2f}",
            exit="error" if report.interrupted else "success",
            errormsg="interrupted by user" if report.interrupted else None,
        )
        hosts = _element("hosts", up=report.hosts_up,
                         down=report.hosts_total - report.hosts_up, total=report.hosts_total)
        return f"{_element('runstats', finished + hosts + chr(10))}\n</nmaprun>\n"


# ---------------------------------------------------------------------------
# -oJ
# ---------------------------------------------------------------------------


class JsonFormat(_Format):
    """Jeden dokument, więc powstaje dopiero na końcu. Portów nie zwija."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._hosts: list[dict] = []

    def host(self, host: HostReport) -> str:
        if self._omit(host):
            return ""
        target = host.target
        self._hosts.append({
            "ip": target.ip,
            "hostname": target.name,
            "up": None if host.listed else host.host_up,
            "up_reason": target.up_reason.value,
            "mac": target.mac,
            "vendor": mac_vendor(target.mac) if target.mac else None,
            "skip_reason": host.skip_reason,
            "timed_out": host.timed_out,
            "elapsed_s": round(host.elapsed_s, 4),
            "srtt_us": host.srtt_us,
            "notes": host.notes,
            "probes_sent": host.probes_sent,
            "replies_received": host.replies_received,
            # Liczba portów, dla których MAMY wynik. Po --host-timeout jest
            # mniejsza od liczby zamówionych i to jest prawda.
            "ports_scanned": _measured(host),
            "ports_requested": host.ports_requested,
            "ports": [
                self._port(result) for result in host.results
                if not self.only_open or result.state in POSSIBLY_OPEN
            ],
            "summary": dict(Counter(str(result.state) for result in host.results)),
            **_system_json(host),
            **_scripts_json(host.scripts),
            **_route_json(host.route),
        })
        return ""

    def _port(self, result: PortResult) -> dict:
        port = {
            "port": result.port,
            "protocol": result.protocol.value,
            "state": result.state.value,
            "reason": result.reason.value,
            "reason_ttl": result.reason_ttl,
            "service": self._service_name(result) or "unknown",
            "rtt_us": result.rtt_us,
            "tryno": result.tryno,
        }
        if result.service:                   # z -sV albo od skryptu
            info = result.service
            port["version"] = {
                "recognised": info.recognised, "tls": info.tls,
                "product": info.product, "version": info.version, "extrainfo": info.extrainfo,
                "hostname": info.hostname, "ostype": info.ostype, "devicetype": info.devicetype,
                "cpe": list(info.cpe),
            }
            if info.unknown_reply:
                probe, reply = info.unknown_reply
                port["version"]["unknown_reply"] = {"probe": probe, "pattern": _as_pattern(reply)}
        return port | _scripts_json(result.scripts)

    def end(self, report: ScanReport) -> str:
        return json.dumps({
            "tool": TOOL,
            "version": VERSION,
            "scan_types": [scan_type.value for scan_type, _ports in report.scans],
            "command_line": report.command_line,
            "started_at": report.started_at,
            "elapsed_s": round(report.elapsed_s, 4),
            "interrupted": report.interrupted,
            "services_source": report.services_source,
            "hosts_total": report.hosts_total,
            "hosts_up": report.hosts_up,
            "hosts": self._hosts,
        }, indent=2, ensure_ascii=False) + "\n"


def _scripts_json(scripts: tuple[ScriptResult, ...]) -> dict:
    """Klucz "scripts", ale tylko wtedy, gdy jest co pokazać."""
    found = [{"id": result.id, "output": result.output, "data": result.data} for result in scripts]
    return {"scripts": found} if found else {}


def _system_json(host: HostReport) -> dict:
    """Klucz "os", ale tylko po udanym -O."""
    found = host.os
    if found is None:
        return {}
    attempt, ports = found.best, found.ports
    counters, uptime = attempt.counters, attempt.counters.uptime_s()
    return {"os": {
        "exact": bool(found.perfect) and not found.is_ambiguous,
        "ambiguous": found.is_ambiguous,         # pasuje tyle systemów, że nie wiadomo który
        "matches": [{
            "name": match.reference.name, "accuracy": round(match.accuracy, 4),
            "classes": [{
                "vendor": kind.vendor, "family": kind.family, "generation": kind.generation or None,
                "type": kind.device, "cpe": list(kind.cpes),
            } for kind in match.reference.classes],
        } for match in found.candidates],
        "problems": list(found.problems),
        "open_tcp_port": ports.open_tcp,
        "closed_tcp_port": ports.closed_tcp if ports.closed_tcp_is_known else None,
        "tries": len(found.attempts),
        "distance": _distance(host),
        "uptime_s": None if uptime is None else round(uptime),
        "last_boot": attempt.last_boot,
        "tcp_sequence_index": attempt.sequence_index,
        "ip_id_sequence": counters.ip_id_name,
        "tcp_timestamps": counters.clock_name if counters.ip_id_name else None,
        "fingerprint": found.fingerprint_lines(VERSION),
    }}


def _route_json(route: Route | None) -> dict:
    """Klucz "trace", ale tylko po --traceroute."""
    if route is None:
        return {}
    return {"trace": {
        "protocol": route.question and route.question.protocol,
        "port": route.question and route.question.port,
        "stopped_by": route.stopped_by and route.stopped_by.value,
        "hops": [
            {"ttl": hop.ttl, "ip": hop.address, "name": hop.name,
             "rtt_ms": None if hop.rtt_ms is None else round(hop.rtt_ms, 3)}
            for hop in route.hops
        ],
    }}


def render(fmt: _Format, report: ScanReport) -> str:
    """Cały raport naraz, dla gotowej listy hostów."""
    return fmt.begin(report) + "".join(map(fmt.host, report.hosts)) + fmt.end(report)
