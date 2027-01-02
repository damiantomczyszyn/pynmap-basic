r"""
Czytnik bazy sond: format pliku, wzorce, szablony wersji i filtr, który chroni
przed odpowiedzią zawieszającą wyrażenia regularne.
"""

import functools
import random
import re
import time

import pytest

from pynmap import service_probes
from pynmap.constants import Protocol
from pynmap.service_probes import (
    BUILTIN_PROBES,
    ProbeDB,
    ProbeFileError,
    landmarks,
    load_probes,
    unescape,
)
from pynmap.services import ServiceInfo, find_nmap_file

try:
    from re import _constants as sre
    from re import _parser as sre_parser
except ImportError:                      # Python 3.10
    import sre_constants as sre
    import sre_parse as sre_parser

HEADER = "Probe TCP NULL q||\nProbe TCP Get q|GET|\n"


def _db(*lines):
    return ProbeDB("\n".join(lines) + "\n", "test")


def _match(line, reply):
    """Wynik jednego wiersza `match` dla podanej odpowiedzi."""
    return _db("Probe TCP Get q|GET|", line).probes[0].recognise(reply)


# ---------------------------------------------------------------------------
# Plik
# ---------------------------------------------------------------------------


def test_directives():
    db = _db(
        "# komentarz", "", "Exclude T:9100-9107,U:53",
        "Probe TCP NULL q||", "totalwaitms 6000", "tcpwrappedms 3000", "match ssh m|^SSH-|",
        r"Probe TCP Get q|GET / HTTP/1.0\r\n\r\n|", "rarity 1", "ports 80, 8000-8002",
        "sslports 443", "fallback Help,Dns", "softmatch http m|^HTTP|",
        "Probe TCP Help q#HELP|#", "Probe UDP Dns q|\\0\\x01| no-payload",
    )
    assert db.is_excluded(9107, Protocol.TCP) and not db.is_excluded(9107, Protocol.UDP)
    assert db.is_excluded(53, Protocol.UDP)
    assert (db.null.wait_s, db.null.wrapped_s) == (6.0, 3.0)
    get, help_, dns = db.probes
    assert get.payload == b"GET / HTTP/1.0\r\n\r\n" and help_.payload == b"HELP|"
    assert (get.rarity, help_.rarity) == (1, 5)
    assert get.expects(8001, tls=False) and not get.expects(8001, tls=True)
    assert get.expects(443, tls=True) and not get.expects(443, tls=False)
    # wzorce sondy, potem tych z `fallback`, na końcu NULL (tylko w TCP)
    assert [probe.name for probe in get.chain] == ["Get", "Help", "Dns", "NULL"]
    assert [probe.name for probe in dns.chain] == ["Dns"]
    assert (dns.protocol, dns.payload) == (Protocol.UDP, b"\0\x01")
    assert get.can_detect("http") and not get.can_detect("ssh")


@pytest.mark.parametrize("lines, message", [
    (["# pusto"], "ani jednej sondy"),
    (["ports 80"], "'ports' przed pierwszą sondą"),
    (["Probe TCP Get q|GET"], "wiersz 1: ma być: Probe TCP"),
    (["Probe SCTP Get q|GET|"], "wiersz 1: ma być: Probe TCP"),
    (["Probe TCP Get q|GET|", "rarity 10"], "wiersz 2: '10' to nie liczba od 1 do 9"),
    (["Probe TCP Get q|GET|", "ports 80-70"], "'70' to nie liczba od 80 do 65535"),
    (["Probe TCP Get q|GET|", "ports http"], "'http' to nie liczba"),
    (["Probe TCP Get q|GET|", "totalwaitms 5"], "'5' to nie liczba od 100"),
    (["Probe TCP Get q|GET|", "kolor zielony"], "nieznane polecenie 'kolor'"),
    (["Probe TCP Get q|GET|", "fallback Nie"], "odsyła do nieznanej 'Nie'"),
])
def test_broken_file_is_explained(lines, message):
    with pytest.raises(ProbeFileError, match=message):
        _db(*lines)


@pytest.mark.parametrize("line, message", [
    ("match http", "ma być m|wzorzec|"),
    ("match http p/x/", "ma być m|wzorzec|"),
    ("match http m|^HTTP", "niedomknięte pole 'm"),
    ("match http m|^HTTP|x", "ewentualnie z flagami i oraz s"),
    ("match http m|(|", "niepoprawny wzorzec"),
    ("match http m|a| p/nginx", "niedomknięte pole 'p/nginx'"),
    ("match http m|a| z/co to/", "nieznane pole 'z'"),
])
def test_broken_pattern_is_found_before_the_scan(tmp_path, line, message):
    """Błąd we własnym pliku ma wyjść od razu, a nie w połowie skanu."""
    path = tmp_path / "moje-sondy"
    path.write_text(f"Probe TCP Get q|GET|\n{line}\n", encoding="utf-8")
    with pytest.raises(ProbeFileError, match=f"wiersz 2.*{message.replace('|', '[|]')}"):
        load_probes(str(path))


def test_missing_file(tmp_path):
    with pytest.raises(ProbeFileError, match="nie udało się odczytać"):
        load_probes(str(tmp_path / "nie-ma"))


@pytest.mark.parametrize("text, expected", [
    (rb"\r\n\t\0\x1B\\\|", b"\r\n\t\0\x1b\\|"), (rb"\x410", b"A0"), (b"abc", b"abc"),
])
def test_unescape(text, expected):
    assert unescape(text) == expected


# ---------------------------------------------------------------------------
# Dopasowanie i szablony
# ---------------------------------------------------------------------------


def test_every_field():
    line = (r"match http m|^HTTP/1\.[01] .*\r\nServer: (\w+)/([\d.]+) \((\w+)\)|s p/$1/ v/$2/ "
            r"i/na $3/ h/serwer/ o/Linux/ d/router/ cpe:/a:firma:$1:$2/ cpe:/o:linux:kernel/a "
            r"cpe:/h:firma:pudelko/")
    finding = _match(line, b"HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx/1.24.0 (Ubuntu)\r\n")
    assert finding.info == ServiceInfo(
        name="http", product="nginx", version="1.24.0", extrainfo="na Ubuntu", hostname="serwer",
        ostype="Linux", devicetype="router",
        cpe=("cpe:/a:firma:nginx:1.24.0", "cpe:/h:firma:pudelko", "cpe:/o:linux:kernel"),
    )
    assert (finding.soft, finding.line) == (False, 2)
    assert _match(line, b"HTTP/1.1 200 OK\r\nServer: nginx\r\n") is None


def test_first_matching_line_wins():
    db = _db("Probe TCP Get q|GET|", "softmatch a m|^x|", "match b m|^xy|")
    assert db.probes[0].recognise(b"xy").info.name == "a"
    assert db.probes[0].recognise(b"xy").soft


@pytest.mark.parametrize("template, group, value", [
    ("$1", b"1.2", "1.2"),
    ("v$1 beta", b"1.2", "v1.2 beta"),
    ("$1, ", b"1.2 ", "1.2"),                          # końcowe przecinki i spacje znikają
    ("$1", b"1.2\r\n", "1.2"),                         # a koniec wiersza nie zostawia kropek
    ("$1 a", b"1.2\r\n", "1.2.. a"),
    ("$P(1)", b"W\0O\0R\0K\0", "WORK"),
    ("$1", b"abc\0def", "abc"),
    ('$SUBST(1,"_",".")', b"1_2_3", "1.2.3"),
    ('$SUBST(1, "\\x41", "")', b"xAyA", "xy"),
    ('$I(1,">")', b"\x01\x02", "258"),
    ('$I(1,"<")', b"\x01\x02", "513"),
    ('$I(1,">")', b"123456789", None),                 # ponad 8 bajtów to nie liczba
    ("$1$2", b"x", None),                              # nie ma drugiej grupy
    ("$NIEMA(1)", b"x", None),
    ("$", b"x", None),
    ("$1", "Łódź".encode(), "Łódź"),
    ("$1", b"\x1b[31mczerwone\x07", ".[31mczerwone."),    # żadnych sterowań terminalem
    ("$1", b"a\xff\xfeb", "a..b"),
])
def test_templates(template, group, value):
    finding = _match(f"match x m|^<(.*)>$|s v/{template}/", b"<" + group + b">")
    assert finding.info.version == value


def test_optional_group_that_did_not_take_part():
    line = r"match x m|^a(?:-(\d+))?| p/a/ v/$1/ i/bez $1/"
    assert _match(line, b"a-5").info == ServiceInfo("x", "a", "5", "bez 5")
    assert _match(line, b"a").info == ServiceInfo("x", "a")


def test_long_values_are_shortened():
    info = _match("match x m|^(.*)$| p/$1/ o/$1/", b"y" * 500).info
    assert info.product == "y" * 75 + "..." and info.ostype == "y" * 27 + "..."


def test_cpe_is_escaped():
    info = _match(r"match x m|^(.*)$| cpe:/a:$1:x/", b"Foo Bar/1:2").info
    assert info.cpe == ("cpe:/a:foo_bar%2F1%3A2:x",)


@pytest.mark.parametrize("info, text", [
    (ServiceInfo("http", "nginx", "1.24.0", "Ubuntu"), "nginx 1.24.0 (Ubuntu)"),
    (ServiceInfo("http", version="2.0"), "2.0"),
    (ServiceInfo("rsync", extrainfo="protocol version 33"), "(protocol version 33)"),
    (ServiceInfo("x"), ""),
    (ServiceInfo("x", "p" * 78, "v" * 78, "i" * 50), "p" * 78 + " " + "v" * 78),
    (ServiceInfo("x", "p" * 78, "v" * 20, "i" * 200),
     "p" * 78 + " " + "v" * 20 + " (" + "i" * 54 + "...)"),
])
def test_version_column(info, text):
    assert info.full_version() == text
    assert len(text) <= 159


# ---------------------------------------------------------------------------
# Filtr stałych fragmentów
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pattern, expected", [
    (rb"^HTTP/1\.[01] \d\d\d .*\r\nServer: nginx", (b"HTTP/1.", b"\r\nServer: nginx")),
    (rb"^220 (?:vsFTPd|inne) gotowe", (b"220 ", b" gotowe")),
    (rb"abc?d", (b"ab",)), (rb"abc*", (b"ab",)), (rb"abc+de", (b"abc", b"de")),
    (rb"abc{0,3}de", (b"ab", b"de")), (rb"abc{2}de", (b"abc", b"de")), (rb"a{b}cd", (b"a{b}cd",)),
    (rb"\x01\x02\0\0\012", (b"\x01\x02\0\0\n",)),
    (rb"ab[]x]cd[^]y]ef[a\]z]gh", (b"ab", b"cd", b"ef", b"gh")),
    (rb"ab(c(d|e)f)?gh", (b"ab", b"gh")),
    (rb"abc|def", ()), (rb"(?i)abc", ()), (rb"ab[[:alpha:]]cd", ()), (rb"\d\w.", ()),
])
def test_landmarks(pattern, expected):
    assert landmarks(pattern) == expected


def test_hostile_reply_does_not_hang_the_scanner():
    """Bez filtra ten wzorzec sprawdza tu miliardy kombinacji."""
    line = r"match http m|^A.*B.*C.*D.*E.*koniec|s"
    started = time.perf_counter()
    assert _match(line, b"A" + b"BCDE" * 1000) is None
    assert time.perf_counter() - started < 0.1


def _example(tree, rng, groups):
    """Losowy tekst zbudowany według drzewa wyrażenia regularnego."""
    out = b""
    for op, value in tree:
        if op is sre.LITERAL:
            out += bytes([value])
        elif op is sre.NOT_LITERAL:
            out += b"!" if value != 33 else b"?"
        elif op is sre.ANY:
            out += rng.choice([b"a", b"0", b" ", b"-"])
        elif op is sre.IN:
            out += bytes([rng.choice(_class_members(tuple(value)))])
        elif op is sre.BRANCH:
            out += _example(rng.choice(value[1]), rng, groups)
        elif op is sre.SUBPATTERN:
            groups[value[0]] = _example(value[3], rng, groups)
            out += groups[value[0]]
        elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            low, high, inner = value
            for _ in range(rng.randint(low, min(int(high), low + 3))):
                out += _example(inner, rng, groups)
        elif op is sre.GROUPREF:
            out += groups.get(value, b"")
    return out


@functools.cache
def _class_members(items):
    """Bajty należące do klasy takiej jak [a-z\\d]; jeśli się da, to drukowalne."""
    members = [number for number in range(256) if _in_class(items, number)]
    return [number for number in members if 32 <= number < 127] or members


def _in_class(items, number):
    kinds = {
        sre.CATEGORY_DIGIT: bytes.isdigit, sre.CATEGORY_SPACE: bytes.isspace,
        sre.CATEGORY_WORD: lambda b: b.isalnum() or b == b"_",
    }
    opposites = {
        sre.CATEGORY_NOT_DIGIT: sre.CATEGORY_DIGIT, sre.CATEGORY_NOT_SPACE: sre.CATEGORY_SPACE,
        sre.CATEGORY_NOT_WORD: sre.CATEGORY_WORD,
    }
    negated = items[0][0] is sre.NEGATE
    byte, found = bytes([number]), False
    for op, value in items[negated:]:
        if op is sre.LITERAL:
            found |= value == number
        elif op is sre.RANGE:
            found |= value[0] <= number <= value[1]
        elif value in opposites:
            found |= not kinds[opposites[value]](byte)
        else:
            found |= kinds[value](byte)
    return found is not negated


every_database = pytest.mark.parametrize("path", [
    str(BUILTIN_PROBES),
    pytest.param(find_nmap_file("nmap-service-probes"), marks=pytest.mark.skipif(
        find_nmap_file("nmap-service-probes") is None, reason="brak nmapa w systemie")),
])


@every_database
def test_filter_never_rejects_a_matching_reply(path):
    """
    Dla każdego wzorca z bazy: tekst, który do niego pasuje, musi przejść filtr.
    Pomyłka filtra byłaby niewidoczna, bo usługa wyszłaby po prostu jako nieznana.
    """
    rng, checked = random.Random(1), 0
    db = load_probes(path)
    for probe in filter(None, [db.null, *db.probes]):
        for match in probe.matches:
            for _ in range(2):
                text = _example(sre_parser.parse(match.pattern, match.flags), rng, {})
                if match.regex.search(text):
                    checked += 1
                    assert match.test(text) is not None, (match.line, match.pattern, text)
    assert checked > 0


@pytest.mark.parametrize("encode", [
    lambda text: text.encode(),
    lambda text: text.replace("\n", "\r\n").encode("utf-8-sig"),       # Notatnik
    lambda text: text.replace("\n", "\r\n").encode("utf-16"),          # PowerShell: > plik
])
def test_file_written_on_windows(tmp_path, encode):
    path = tmp_path / "moje"
    path.write_bytes(encode("# Żółty czujnik\nProbe TCP NULL q||\n"
                            "match żarówka m|^żółty (\\S+)| p/Żółty czujnik/ v/$1/\n"))
    probes = load_probes(str(path))
    assert probes.null.recognise("żółty łóś".encode()).info == ServiceInfo(
        "żarówka", "Żółty czujnik", "łóś")


def test_file_in_an_old_encoding(tmp_path):
    """Windows-1250: nazwa wyjdzie z krzakami, ale wzorzec działa na bajtach."""
    path = tmp_path / "moje"
    path.write_bytes("Probe TCP NULL q||\nmatch x m|^żółty| p/Mój/\n".encode("cp1250"))
    assert load_probes(str(path)).null.recognise("żółty".encode("cp1250")).info.product == "Mój"


def test_filter_checks_the_order_of_fragments():
    """Tekst z fragmentami w złej kolejności odpada, zanim ktokolwiek skompiluje wzorzec."""
    probe = _db("Probe TCP Get q|GET|", "match x m|^ab.*cd.*ef|").probes[0]
    assert probe.recognise(b"ab ef cd") is None and probe.matches[0].regex is None
    assert probe.recognise(b"ab cd ef") is not None


def test_repeated_reply_is_not_checked_again(monkeypatch):
    """Usługa często na każde pytanie odpisuje to samo, a wzorców są tysiące."""
    searched, search = [], service_probes._search
    monkeypatch.setattr(service_probes, "_search",
                        lambda regex, data: searched.append(data) or search(regex, data))
    db = _db("Probe TCP NULL q||", "match a m|^ab|", "Probe TCP Get q|GET|", "match b m|^ac|",
             "Probe TCP Help q|HELP|", "fallback Get")
    assert [probe.recognise(b"ac ab").info.name for probe in db.probes] == ["b", "b"]
    assert [probe.recognise(b"nic") for probe in [db.null, *db.probes]] == [None] * 3
    assert searched == [b"ac ab"]


def test_pattern_flags():
    assert _match("match x m|^Witaj swiecie|i", b"WITAJ SWIECIE") is not None
    assert _match("match x m|^Witaj swiecie|", b"WITAJ SWIECIE") is None
    assert _match("match x m|^a.b|s", b"a\nb") is not None
    assert _match("match x m|^a.b|", b"a\nb") is None


# ---------------------------------------------------------------------------
# Wrogie odpowiedzi: `re` nie ma limitu kroków
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("nested, simpler, continuation", [
    (rb"([\w.]+)+", rb"([\w.]+)", b"\n"),
    (rb"(?:\w+ ?)+", rb"\w(?: ?\w)* ?", b"\n"),
    (rb"(?:[\w.]+(?:, )?)+", rb"[\w.](?:(?:, )?[\w.])*(?:, )?", rb"\]"),
    (rb"(?:[^<]+|<(?!/a>))*?", rb"(?:[^<]|<(?!/a>))*?", b"<b"),
    (rb"((?:[^%]+|%(?!25))+?)", rb"((?:[^%]|%(?!25))+?)", b"%25"),
])
def test_nested_repeats_are_simplified(nested, simpler, continuation):
    """Uproszczony wzorzec znajduje dokładnie to samo, tylko nie liczy latami."""
    assert service_probes._simplify(nested + continuation) == simpler + continuation
    old, new = (re.compile(b"(%s)%s" % (p, continuation)) for p in (nested, simpler))
    random_ = random.Random(1)
    pieces = [b"x", b"y", b" ", b", ", b".", b"\n", b"]", b"<", b"<b", b"</a>", b"%", b"%25"]
    matched = 0
    for _ in range(3000):
        text = b"".join(random_.choice(pieces) for _ in range(random_.randint(1, 9)))
        expected, found = old.search(text), new.search(text)
        assert (expected and expected.regs) == (found and found.regs), text
        matched += expected is not None
    assert matched > 100


def _nested_repeats(tree):
    """
    Pętle, których obrót można podzielić na kilka: ciało samo jest powtórzeniem,
    a reszta ciała może być pusta. Tylko one kosztują wykładniczo.
    """
    repeats = sre.MAX_REPEAT, sre.MIN_REPEAT

    def shortest(items):
        return sum(
            value[0] * shortest(value[2]) if op in repeats
            else shortest(value[3]) if op is sre.SUBPATTERN
            else min(map(shortest, value[1])) if op is sre.BRANCH
            else op not in (sre.AT, sre.ASSERT, sre.ASSERT_NOT, sre.GROUPREF)
            for op, value in items
        )

    def variants(body):
        if len(body) == 1 and body[0][0] is sre.SUBPATTERN:
            return variants(list(body[0][1][3]))
        if len(body) == 1 and body[0][0] is sre.BRANCH:
            return [variant for branch in body[0][1][1] for variant in variants(list(branch))]
        return [body]

    found = []
    for op, value in tree:
        inside = []
        if op in repeats:
            inside = [value[2]]
            if value[1] == sre.MAXREPEAT:
                found += [
                    body for body in variants(list(value[2])) for k, (inner, what) in enumerate(body)
                    if inner in repeats and what[1] == sre.MAXREPEAT
                    and shortest(body[:k] + body[k + 1:]) == 0
                ]
        elif op is sre.SUBPATTERN:
            inside = [value[3]]
        elif op is sre.BRANCH:
            inside = value[1]
        for part in inside:
            found += _nested_repeats(part)
    return found


def test_nested_repeats_are_noticed():
    for pattern, count in ((rb"(x+)+", 1), (rb"(?:a|(?:x* ?)+)", 1), (rb"(?:x+\n)*y+", 0)):
        assert len(_nested_repeats(sre_parser.parse(pattern))) == count, pattern


@every_database
def test_no_pattern_takes_exponential_time(path):
    db = load_probes(path)
    left = [
        match.line for probe in filter(None, [db.null, *db.probes]) for match in probe.matches
        if _nested_repeats(sre_parser.parse(match.regex.pattern, match.flags))
    ]
    assert left == []


@pytest.mark.parametrize("pattern", [
    rb"(x+)+?a", rb"(?:x+|y)*?z", rb"(?:[^<]+|<a)*?x", rb"(?:[^\r\n]+\r\n)*?", rb"(?:\d+\.)+",
])
def test_other_repeats_are_left_alone(pattern):
    assert service_probes._simplify(pattern) == pattern


@pytest.mark.parametrize("pattern, reply", [
    (r"^v([\w.]+)+\r\n", b"v" + b"1" * 4000),                                    # wykładniczo
    (r"^(\d[-.\w ]+) +ready +(.*)\r\n", b"1" + b" ready " * 600),                # wielomianowo
    (r"^.*a.*b.*c.*d(\w+) e", (b"a b c d1 " * 460)[:4096]),
])
def test_hostile_reply_does_not_hang_the_scan(pattern, reply):
    started = time.perf_counter()
    assert _match(f"match x m|{pattern}|s", reply) is None
    assert time.perf_counter() - started < 5


def test_slow_search_gives_up(monkeypatch):
    monkeypatch.setattr(service_probes, "MAX_SEARCH_S", -1.0)
    assert _match("match x m|x$|", b"y" * 31 + b"x").soft is False       # krótkich nie dotyczy
    assert _match("match x m|x$|", b"y" * 32 + b"x") is None


def test_pattern_unknown_to_python_is_skipped_during_the_scan():
    """Baza nmapa może kiedyś użyć składni, której `re` nie zna. To nie powód do awarii."""
    db = _db("Probe TCP Get q|GET|", "match a m|^x(?&nazwa)|", "match b m|^x| z/nowe/",
             "match c m|^x|")
    for _ in range(2):
        assert db.probes[0].recognise(b"x").info.name == "c"
    with pytest.raises(ProbeFileError):
        db.check()


def test_fallback_to_a_repeated_name_means_the_first_one():
    db = _db("Probe TCP Get q|GET|", "match a m|^x|", "Probe TCP Get q|GET 2|", "match b m|^x|",
             "Probe TCP Help q|HELP|", "fallback Get")
    assert db.probes[2].recognise(b"x").info.name == "a"
