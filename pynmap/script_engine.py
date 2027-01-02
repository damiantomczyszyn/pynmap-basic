"""
Silnik skryptów — odpowiednik nse_main.lua i script_db.

Skrypt to plik Pythona z katalogu `scripts` albo wskazany przez użytkownika.
Jak go napisać, mówi nagłówek scripting.py. Tutaj:

  * load()        wczytuje pliki,
  * choose()      wybiera skrypty: nazwa, "http-*", kategoria, wyrażenie, plik, katalog,
  * script_scan() sprawdza reguły i uruchamia skrypty, po kilkadziesiąt naraz.

Skrypty działają w tym samym procesie co skaner i mogą wszystko, co on. Tak samo
jest w nmapie. Dlatego cudzy skrypt trzeba najpierw przeczytać.
"""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import re
import sys
import threading
import traceback
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from difflib import get_close_matches
from fnmatch import fnmatchcase
from importlib.machinery import SourceFileLoader
from pathlib import Path

from .constants import PortState, Protocol
from .engine import HostReport, ScanOptions, StageClock
from .links import (
    Connection,
    NoAnswer,
    TcpLink,
    UdpLink,
    in_time,
    run_conversations,
    tls_context,
    tls_name,
)
from .ports import PortResult, ScriptResult
from .progress import CHECK_EVERY_S
from .scripting import Host, Net, Port, tls
from .services import ServiceInfo
from .targets import Target
from .webclient import USER_AGENT, Website

BUILTIN_SCRIPTS = Path(__file__).with_name("scripts")

CONNECT_TIMEOUT_S = 5.0
ANSWER_TIMEOUT_S = 10.0             # także na uzgodnienie TLS: ESP32 liczy je kilka sekund
SCRIPT_TIMEOUT_S = 120.0            # pułapka na skanery potrafi mówić po bajcie przez tydzień


class ScriptError(ValueError):
    """Zły skrypt, zły wybór albo złe argumenty; kończy program przed skanem."""


# ---------------------------------------------------------------------------
# Wczytywanie
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Script:
    id: str
    path: Path
    description: str
    categories: frozenset[str]
    portrule: Callable[[Host, Port], bool] | None
    hostrule: Callable[[Host], bool] | None
    action: Callable
    by_name: bool = False          # wybrany z nazwy pokazuje więcej, jakby było -v
    forced: bool = False           # "+nazwa": bez pytania reguły


def load(path: Path) -> Script:
    name = path.name.removesuffix(".py")
    module_name = "pynmap_script_" + re.sub(r"\W", "_", name)
    spec = importlib.util.spec_from_loader(module_name, SourceFileLoader(module_name, str(path)))
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:                    # cudzy kod: może się tam stać cokolwiek
        where = f", wiersz {exc.lineno}" if isinstance(exc, SyntaxError) else ""
        raise ScriptError(f"nie udało się wczytać skryptu {path}{where}: "
                          f"{type(exc).__name__}: {exc}") from exc
    portrule, hostrule = (getattr(module, rule, None) for rule in ("portrule", "hostrule"))
    categories = getattr(module, "CATEGORIES", ())
    if not callable(getattr(module, "action", None)):
        raise ScriptError(f"skrypt {path} nie ma funkcji action()")
    if not (callable(portrule) or callable(hostrule)):
        raise ScriptError(f"skrypt {path} nie ma funkcji portrule() ani hostrule()")
    return Script(
        id=name, path=path, description=inspect.cleandoc(module.__doc__ or ""),
        categories=frozenset([categories] if isinstance(categories, str) else categories),
        portrule=portrule, hostrule=hostrule, action=module.action,
    )


def load_directory(path: Path) -> list[Script]:
    return [load(file) for file in sorted(path.glob("*.py"))]


# ---------------------------------------------------------------------------
# Wybór
# ---------------------------------------------------------------------------


def choose(rules: str, available: list[Script] | None = None) -> list[Script]:
    """
    Skrypty wybrane przez --script: po przecinku nazwy ("http-*"), kategorie,
    wyrażenia ("default and not http-*"), pliki i katalogi.
    """
    available = load_directory(BUILTIN_SCRIPTS) if available is None else available
    chosen: dict[str, Script] = {}
    for part in rules.split(","):
        rule = part.strip()
        forced, rule = rule.startswith("+"), rule.lstrip("+").strip()
        if not rule:
            continue
        for script in _matching(rule, available) or _from_disk(rule, available):
            known = chosen.get(script.id)
            chosen[script.id] = replace(
                script, forced=forced or bool(known and known.forced),
                by_name=script.by_name or bool(known and known.by_name))
    return sorted(chosen.values(), key=lambda script: script.id)


def _matching(rule: str, available: list[Script]) -> list[Script]:
    try:
        condition = _Expression(rule)
    except ScriptError:
        if Path(rule).exists() or Path(rule + ".py").exists():     # ścieżka ze spacją
            return []
        raise
    return [replace(script, by_name=by_name) for script in available
            for matches, by_name in [condition.check(script)] if matches]


def _from_disk(rule: str, available: list[Script]) -> list[Script]:
    for path in (Path(rule), Path(rule + ".py")):
        if path.is_file():
            return [replace(load(path), by_name=True)]
        if path.is_dir():
            found = load_directory(path)
            if not found:
                raise ScriptError(f"w katalogu '{rule}' nie ma skryptów (*.py)")
            return found
    known = sorted(set().union(*(script.categories for script in available)))
    similar = get_close_matches(rule, [*known, *(script.id for script in available)], 1)
    raise ScriptError(
        f"'{rule}' nie pasuje do żadnego skryptu, kategorii ({', '.join(known)}), pliku ani "
        f"katalogu. {f'Może chodziło o {similar[0]}? ' if similar else ''}"
        "Listę skryptów pokazuje --script-help all"
    )


class _Expression:
    """Wyrażenie z --script: nazwy i kategorie połączone przez and, or, not i nawiasy."""

    def __init__(self, text: str):
        self._text = text
        self._words = re.findall(r"[()]|[^\s()]+", text)
        self._condition = self._either()
        if self._words:
            raise ScriptError(f"nie rozumiem '{self._words[0]}' w wyrażeniu '{text}'")

    def check(self, script: Script) -> tuple[bool, bool]:
        """(czy pasuje, czy zdecydowała o tym nazwa)."""
        self._by_name = False
        return self._condition(script), self._by_name

    def _either(self) -> Callable[[Script], bool]:
        parts = [self._both()]
        while self._next_is("or"):
            parts.append(self._both())
        # lista, a nie generator: każda część musi powiedzieć, czy trafiła nazwą
        return lambda script: any([part(script) for part in parts])  # noqa: C419

    def _both(self) -> Callable[[Script], bool]:
        parts = [self._one()]
        while self._next_is("and"):
            parts.append(self._one())
        return lambda script: all([part(script) for part in parts])  # noqa: C419

    def _one(self) -> Callable[[Script], bool]:
        if self._next_is("not"):
            part = self._one()
            return lambda script: not part(script)
        if self._next_is("("):
            part = self._either()
            if not self._next_is(")"):
                raise ScriptError(f"brakuje ')' w wyrażeniu '{self._text}'")
            return part
        if not self._words or self._words[0].lower() in (")", "and", "or"):
            raise ScriptError(f"niedokończone wyrażenie '{self._text}'")
        word = self._words.pop(0)
        return lambda script: self._word_fits(word, script)

    def _next_is(self, word: str) -> bool:
        if self._words and self._words[0].lower() == word:
            self._words.pop(0)
            return True
        return False

    def _word_fits(self, word: str, script: Script) -> bool:
        if word.lower() in ("all", "true") or word.lower() in script.categories:
            return True
        name = word.lower().removesuffix(".py").removesuffix(".nse")
        found = fnmatchcase(script.id.lower(), name)
        self._by_name |= found
        return found


# ---------------------------------------------------------------------------
# Argumenty: --script-args user=ala,http.useragent="a, b",paths={/a,/b}
# ---------------------------------------------------------------------------

_BARE_WORD = re.compile(r"[^,={}\n]*")
_QUOTED = re.compile(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'', re.S)


def parse_arguments(text: str) -> dict:
    """Same nazwy, bez "=", znaczą: włączone."""
    reader = _ArgumentReader("{" + text + "}")
    values = reader.table()
    if reader.rest:
        raise ScriptError(f"--script-args: nie rozumiem '{reader.rest[:-1]}'")
    return dict.fromkeys(values, True) if isinstance(values, list) else values


class _ArgumentReader:
    def __init__(self, text: str):
        self.rest = text.strip()

    def table(self) -> dict | list:
        """{a, b} to lista, a {a=1, b=2} słownik."""
        self._take("{")
        named, plain = {}, []
        while not self._skip("}"):
            value = self._value()
            if isinstance(value, str) and self._skip("="):
                named[value] = self._value()
            elif value != "":
                plain.append(value)
            if not self.rest.startswith("}"):
                self._take(",")
        if not named:
            return plain
        return named | {word: True for word in plain if isinstance(word, str)}

    def _value(self) -> str | dict | list:
        self.rest = self.rest.lstrip()
        if self.rest.startswith("{"):
            return self.table()
        quoted = _QUOTED.match(self.rest)
        found = quoted or _BARE_WORD.match(self.rest)
        self.rest = self.rest[found.end():].lstrip()
        if quoted:
            return re.sub(r"\\(.)", r"\1", quoted[1] if quoted[1] is not None else quoted[2])
        return found[0].strip()

    def _skip(self, sign: str) -> bool:
        self.rest = self.rest.lstrip()
        found = self.rest.startswith(sign)
        self.rest = self.rest[found:]
        return found

    def _take(self, sign: str) -> None:
        if not self._skip(sign):
            raise ScriptError(f"--script-args: brakuje '{sign}' przed '{self.rest[:-1]}'")


# ---------------------------------------------------------------------------
# Uruchamianie
# ---------------------------------------------------------------------------


@dataclass
class ScriptOptions:
    scripts: list[Script]
    service_name: Callable[[int, Protocol], str | None]     # nazwa z numeru portu
    arguments: dict = field(default_factory=dict)
    timeout_s: float = SCRIPT_TIMEOUT_S                     # --script-timeout; 0 = bez limitu
    verbose: int = 0
    debug: bool = False                                     # -d: ślad stosu po błędzie w skrypcie
    trace: Callable[[str], None] | None = None              # --script-trace


class ScriptRunner:
    """Uruchamia wybrane skrypty i dopisuje ich wyniki do raportów."""

    def __init__(self, opts: ScanOptions, options: ScriptOptions):
        self.opts, self.options = opts, options
        self._clock = StageClock(opts)
        self._websites: dict[tuple[str, int], Website] = {}

    async def run(self, reports: list[HostReport]) -> None:
        turn = asyncio.Semaphore(self.opts.conversations_at_once())
        tasks = [asyncio.ensure_future(self._run(turn, *job))
                 for report in reports for job in self._jobs(report)]
        watcher = asyncio.ensure_future(self._report_progress(tasks))
        try:
            await asyncio.gather(*tasks)
        finally:
            watcher.cancel()
        for report in reports:
            for owner in (report, *report.results):
                owner.scripts = tuple(sorted(owner.scripts, key=lambda result: result.id))

    async def _report_progress(self, tasks: list[asyncio.Future]) -> None:
        while self.opts.on_progress and tasks:
            await asyncio.sleep(CHECK_EVERY_S)
            self.opts.on_progress(lambda: sum(task.done() for task in tasks) / len(tasks))

    def _jobs(self, report: HostReport) -> list[tuple]:
        """Co uruchomić na hoście: (raport, wynik portu albo None, skrypt, host, port)."""
        open_ports = [result for result in report.results
                      if result.state in (PortState.OPEN, PortState.OPEN_FILTERED)]
        ports = [self._port(result) for result in open_ports]
        target = report.target
        host = Host(target.ip, target.name, target.mac, tuple(ports))
        jobs = []
        for script in self.options.scripts:
            if script.hostrule and self._wanted(script, report, host, None):
                jobs.append((report, None, script, host, None))
            for result, port in zip(open_ports, ports, strict=True):
                if script.portrule and self._wanted(script, result, host, port):
                    jobs.append((report, result, script, host, port))
        return jobs

    def _port(self, result: PortResult) -> Port:
        info = result.service
        name = (info and info.name) or self.options.service_name(result.port, result.protocol)
        return Port(
            result.port, result.protocol.value, result.state.value, name or "unknown",
            product=info and info.product, version=info and info.version,
            tls=bool(info and info.tls), identified=bool(info and info.recognised),
        )

    def _wanted(self, script: Script, owner: HostReport | PortResult, host: Host,
                port: Port | None) -> bool:
        try:
            return script.forced or bool(
                script.portrule(host, port) if port else script.hostrule(host))
        except Exception as exc:
            owner.scripts += (self._failure(script, exc),)
            return False

    async def _run(
        self, turn: asyncio.Semaphore, report: HostReport, result: PortResult | None,
        script: Script, host: Host, port: Port | None,
    ) -> None:
        async with turn:
            left, limit = self._clock.left(report), self.options.timeout_s or None
            host_ends_first = left is not None and (limit is None or left < limit)
            net = self._net(script, report.target, host, port, result)
            work = asyncio.ensure_future(_call(script.action, host, port, net))
            work.add_done_callback(lambda done: done.cancelled() or done.exception())
            try:
                done, _ = await asyncio.wait([work], timeout=left if host_ends_first else limit)
                answer = (ScriptResult.of(script.id, work.result()) if done
                          else None if host_ends_first else self._too_long(script))
            except (NoAnswer, OSError, asyncio.TimeoutError) as exc:
                self._trace(script, host, port, f"koniec: {exc or type(exc).__name__}")
                return
            except Exception as exc:
                answer = self._failure(script, exc)
            finally:
                work.cancel()
            if answer:
                (result or report).scripts += (answer,)

    def _too_long(self, script: Script) -> ScriptResult:
        """nmap o tym milczy, a wtedy nie wiadomo, czy skrypt nie miał nic do powiedzenia."""
        return ScriptResult(script.id, f"przerwany po {self.options.timeout_s:g} s (--script-timeout)")

    def _failure(self, script: Script, exc: Exception) -> ScriptResult:
        """Błąd w skrypcie nie przerywa skanu, ale musi być widoczny."""
        if self.options.debug:
            traceback.print_exception(exc, file=sys.stderr)
        hint = "" if self.options.debug else " (więcej: -d)"
        return ScriptResult(script.id, f"BŁĄD w skrypcie: {type(exc).__name__}: {exc}{hint}")

    # -- sieć dla skryptu ---------------------------------------------------

    def _net(self, script: Script, target: Target, host: Host, port: Port | None,
             result: PortResult | None) -> Net:
        def trace(direction: str, data: bytes) -> None:
            self._trace(script, host, port, f"{direction} {_shown(data)}")

        @asynccontextmanager
        async def connect(
            number: int, protocol: str, encrypted: bool, alpn: Sequence[str] = ()
        ) -> AsyncIterator[Connection]:
            if protocol == "udp":
                opening = UdpLink.open(target, number, self.opts)
            else:
                opening = TcpLink.open(target, number, self.opts,
                                       tls_context(alpn) if encrypted else None)
            try:
                link = await in_time(
                    opening, ANSWER_TIMEOUT_S if encrypted else CONNECT_TIMEOUT_S)
            except asyncio.TimeoutError:
                raise NoAnswer(f"port {number} nie przyjął połączenia") from None
            except ValueError as exc:                   # nazwa, której nie przyjmuje TLS
                raise NoAnswer(str(exc)) from None
            try:
                yield Connection(link, tls_name(target), ANSWER_TIMEOUT_S,
                                 trace if self.options.trace else None)
            finally:
                link.close()

        def website(number: int) -> Website:
            """Jedna na port, wspólna dla wszystkich skryptów: razem korzystają z pamięci."""
            key = target.ip, number
            if key not in self._websites:
                known = next((p for p in host.ports if (p.number, p.protocol) == (number, "tcp")),
                             Port(number))
                address = target.ip.partition("%")[0]
                name = target.name or (f"[{address}]" if target.is_ipv6 else address)
                self._websites[key] = Website(
                    lambda encrypted: connect(number, "tcp", encrypted), name, number,
                    tls=known.tls if known.identified else None, guess_tls=tls(host, known),
                    user_agent=str(self.options.arguments.get("http.useragent", USER_AGENT)),
                )
            return self._websites[key]

        def describe(change: Callable[[ServiceInfo], ServiceInfo]) -> None:
            result.service = change(result.service or ServiceInfo())

        return Net(script.id, host, port, connect, website, describe, self.options.arguments,
                   self.options.verbose + script.by_name)

    def _trace(self, script: Script, host: Host, port: Port | None, text: str) -> None:
        if self.options.trace:
            where = f"{host.ip} {port.number}/{port.protocol}" if port else host.ip
            self.options.trace(f"{script.id} {where}: {text}")


def _shown(data: bytes, limit: int = 300) -> str:
    text = data[:limit].decode("ascii", "backslashreplace")
    text = "".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in text)
    return f"{text}{'...' if len(data) > limit else ''} ({len(data)} B)"


async def _call(action: Callable, *arguments: object) -> object:
    """
    Uruchamia action(). Zwykła funkcja (bez async) idzie do osobnego wątku, żeby
    zajęta czekaniem na sieć nie zatrzymywała pozostałych.
    """
    if inspect.iscoroutinefunction(action):
        return await action(*arguments)
    loop = asyncio.get_running_loop()
    done = loop.create_future()

    def finish(value: object, exc: Exception | None) -> None:
        if not done.done():                     # po limicie czasu nikt już nie czeka
            done.set_exception(exc) if exc else done.set_result(value)

    def work() -> None:
        value = failure = None
        try:
            value = action(*arguments)
        except Exception as exc:
            failure = exc
        if not loop.is_closed():
            loop.call_soon_threadsafe(finish, value, failure)

    # daemon: zawieszony skrypt nie może wstrzymać zakończenia programu
    threading.Thread(target=work, daemon=True).start()
    return await done


def script_scan(reports: Iterable[HostReport], opts: ScanOptions, options: ScriptOptions) -> None:
    """Wygodny wrapper: uruchamia skrypty na gotowych raportach."""
    run_conversations(ScriptRunner(opts, options).run(list(reports)))
