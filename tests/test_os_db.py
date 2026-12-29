"""
Baza odcisków: czytanie, wyrażenia, dopasowanie i wpisy zrobione z odcisków.

Tabela wyrażeń i zasady dopasowania to odpowiedzi nmapa 7.98 na bazy z wymyślonymi
systemami.
"""

import random
import re

import pytest
from impostor import Impostor, interrogate, random_system

from pynmap import os_db as module
from pynmap.os_db import (
    BUILTIN_OS_DB,
    MAX_MATCHES,
    OsClass,
    OsDatabase,
    OsDatabaseError,
    check,
    generalised,
    load_os_database,
    satisfies,
)

POINTS = """MatchPoints
SEQ(SP=5%GCD=10%TI=20)
T5(R=50%DF=10%W=20%F=20)
T6(R=100)
"""
FOUND = {"SEQ": {"SP": "104", "GCD": "1", "TI": "Z"}, "T5": {"R": "Y", "DF": "Y", "W": "0", "F": "AR"},
         "T6": {"R": "N"}}


def _database(*entries, points=POINTS):
    return OsDatabase("\n\n".join((points, *entries)), "baza")


def _names(database, found=None, **options):
    return [(match.reference.name, round(match.accuracy, 3))
            for match in database.match(found or FOUND, **options)]


# ---------------------------------------------------------------------------
# Czytanie
# ---------------------------------------------------------------------------


def test_reading_an_entry():
    database = _database("""\
# komentarz przed wpisem
Fingerprint Router domowy
Class Firma | Linux | 2.6.X | WAP
CPE cpe:/h:firma:router
CPE cpe:/o:linux:linux_kernel:2.6 auto
Class Firma | embedded || WAP
# komentarz w środku
SEQ(SP=FB-105%GCD=1-6)
T5(R=Y%O=%Q=)
""")
    found = database.references[0]
    assert (found.name, found.line) == ("Router domowy", 8)
    assert found.classes == (
        OsClass("Firma", "Linux", "2.6.X", "WAP",
                ("cpe:/h:firma:router", "cpe:/o:linux:linux_kernel:2.6")),
        OsClass("Firma", "embedded", "", "WAP"))
    assert [(line.name, line.tests) for line in found.tests] == [
        ("SEQ", (("SP", "FB-105"), ("GCD", "1-6"))), ("T5", (("R", "Y"), ("O", ""), ("Q", "")))]
    assert database.points["T5"] == {"R": 50, "DF": 10, "W": 20, "F": 20}


def test_lines_are_numbered_like_in_an_editor():
    text = POINTS + "\n\n# komentarz\nFingerprint A\nT6(R=N)\n\n\nFingerprint B\nT6(R=N)"
    found = OsDatabase(text, "baza").references
    assert [text.split("\n")[reference.line - 1] for reference in found] == \
        ["Fingerprint A", "Fingerprint B"]


@pytest.mark.parametrize("text, message", [
    ("", "brak wpisu MatchPoints"), ("Fingerprint A\nT6(R=N)\n", "brak wpisu MatchPoints"),
    (POINTS + "\nFinger A\nT6(R=N)\n", "baza:6: nieznany wpis 'Finger A'"),
    (POINTS + "\nFingerprint\nT6(R=N)\n", "nieznany wpis"),
    (POINTS + "\nFingerprint A\nClass Linux | Linux\n", "baza:6: zła klasa"),
    ("MatchPoints\nT6(R=100\n", "to nie jest linia testów: 'T6\\(R=100'"),
])
def test_broken_files(text, message):
    with pytest.raises(OsDatabaseError, match=message):
        OsDatabase(text, "baza")


def test_what_comes_before_the_points_is_a_header():
    """Baza nmapa zaczyna się od wersji programu, od której jest zrozumiała."""
    database = OsDatabase("NmapVersion 7.90\n\n" + POINTS + "\nFingerprint A\nT6(R=N)\n", "baza")
    assert [reference.name for reference in database.references] == ["A"]


# ---------------------------------------------------------------------------
# Wyrażenia
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value, expression, expected", [
    ("Y", "Y", True), ("Y", "N", False), ("", "", True), ("AS", "", False), ("", "AS", False),
    ("A+", "A|A+", True), ("S+", "S|A", False), ("40", "40|50-60", True), ("55", "40|50-60", True),
    ("104", "FB-105", True), ("105", "FB-105", True), ("106", "FB-105", False),
    ("FF", "0-0", False), ("0", "0-0", True), ("5", ">4", True), ("5", ">5", False),
    ("5", "<6", True), ("5", "<5", False), ("I", ">0", False), ("Z", "0-5", False),
    # porównujemy tekst, a zero z przodu zmienia tylko tekst
    ("40", "040", True),
    ("M5B4ST11NW7", "M5B4ST11NW7|M5AC", True),
    ("M5B4ST11NW6", "M[4D8-5B4]ST11NW[5|6]", True), ("M5B4ST11NW7", "M[4D8-5B4]ST11NW[5|6]", False),
    ("M5B5ST11NW6", "M[4D8-5B4]ST11NW[5|6]", False), ("NM5B4ST11NW5", "M[4D8-5B4]ST11NW[5|6]", False),
    ("M5B4", "M[>500]|", True), ("", "M[>500]|", True),
])
def test_expressions(value, expression, expected):
    assert satisfies(value, expression) is expected


# ---------------------------------------------------------------------------
# Dopasowanie
# ---------------------------------------------------------------------------


def test_accuracy_is_a_share_of_the_points():
    database = _database(
        "Fingerprint Wszystko\nSEQ(SP=100-105%GCD=1-6%TI=Z)\nT5(R=Y%DF=Y%W=0%F=AR)\nT6(R=N)",
        "Fingerprint Inne okno\nSEQ(SP=100-105%GCD=1-6%TI=Z)\nT5(R=Y%DF=Y%W=1%F=AR)\nT6(R=N)",
        "Fingerprint Bez SEQ\nT5(R=Y%DF=N%W=0%F=AR)\nT6(R=N)")
    assert _names(database) == [
        ("Wszystko", 1), ("Bez SEQ", round(1 - 10 / 200, 3)), ("Inne okno", round(1 - 20 / 235, 3))]


def test_only_tests_known_to_both_sides_count():
    """Test bez wagi albo taki, którego w odcisku nie ma, niczego nie zmienia."""
    database = _database("Fingerprint A\nSEQ(SP=0%CI=RD)\nT5(R=Y%RD=5)\nU1(R=N)\nT6(R=N)")
    found = {"SEQ": {"CI": "Z"}, "T5": {"R": "Y", "RD": "0"}, "T6": {"R": "N"}}
    assert _names(database, found) == [("A", 1)]
    assert _names(database, {"IE": {"R": "N"}}) == []             # nie ma o czym mówić


def test_threshold_is_inclusive():
    points = "MatchPoints\nT5(R=85%DF=15)\n"
    database = _database("Fingerprint A\nT5(R=Y%DF=N)", "Fingerprint B\nT5(R=N%DF=Y)", points=points)
    found = {"T5": {"R": "Y", "DF": "Y"}}
    assert _names(database, found) == [("A", 0.85)]
    assert _names(database, found, at_least=0.1) == [("A", 0.85), ("B", 0.15)]
    assert _names(database, found, at_least=0.851) == []


def test_one_match_per_name_and_the_better_one():
    database = _database("Fingerprint A\nT5(R=Y%DF=N%W=0%F=AR)\nT6(R=N)",
                         "Fingerprint B\nT5(R=Y%DF=Y%W=0%F=AR)\nT6(R=N)",
                         "Fingerprint A\nT5(R=Y%DF=Y%W=0%F=AR)\nT6(R=N)")
    assert _names(database) == [("B", 1), ("A", 1)]


def test_number_of_matches_is_limited():
    database = _database(*(f"Fingerprint System {n}\nT6(R=N)" for n in range(50)))
    assert [name for name, _ in _names(database)] == [f"System {n}" for n in range(MAX_MATCHES)]


def test_giving_up_early_does_not_change_the_result():
    """Wpis porzucamy, gdy straci za dużo punktów. To ma być tylko szybsze."""
    rand = random.Random(3)
    systems = [random_system(rand) for _ in range(40)]
    points = module._read(BUILTIN_OS_DB).split("\n\n")[1]
    entries = [f"Fingerprint {n}\n" + "\n".join(_lines(system)) for n, system in enumerate(systems)]
    database = _database(*entries, points=points)
    for number in range(0, 40, 4):
        found = interrogate(Impostor(systems[number], "10.1.2.3")).fingerprint()
        everything = dict(_names(database, found, at_least=0))
        expected = {name for name, accuracy in everything.items() if accuracy >= 0.3}
        assert {name for name, _ in _names(database, found, at_least=0.3)} == expected
        assert everything[str(number)] == max(everything.values())


def _lines(system):
    return [f"{line}({'%'.join(f'{test}={value}' for test, value in tests.items())})"
            for line, tests in system.items()]


def test_grades_remembered_between_tries_belong_to_one_fingerprint():
    database = _database("Fingerprint A\nSEQ(TI=Z)\nT5(R=Y%W=0)", "Fingerprint B\nSEQ(TI=Z)\nT5(R=Y%W=1)")
    for window, best in (("0", "A"), ("1", "B"), ("0", "A")):
        assert _names(database, {"SEQ": {"TI": "Z"}, "T5": {"R": "Y", "W": window}})[0] == (best, 1)


def test_common_lines_are_checked_first(monkeypatch):
    """Od tego zależy czas: w bazie nmapa prawie każdy wpis ma linię, której nie ma nikt inny."""
    grade, graded = OsDatabase._grade, []
    monkeypatch.setattr(OsDatabase, "_grade", lambda self, line, found: (
        graded.append(line.text), grade(self, line, found))[1])
    database = _database(*(f"Fingerprint {n}\nSEQ(TI={n:X})\nT5(R=N)" for n in range(100)))
    assert _names(database) == []
    assert graded == ["T5(R=N)"]


def test_entries_added_after_a_search_are_found_too():
    database = _database("Fingerprint A\nT6(R=N)")
    assert _names(database) == [("A", 1)]
    database.add("Fingerprint B\nT6(R=N)", "moja", own=True)
    assert _names(database) == [("B", 1), ("A", 1)]


# ---------------------------------------------------------------------------
# Wpis z odcisku
# ---------------------------------------------------------------------------

PRINTED = """\
OS:SCAN(V=0.8.0%E=4%D=12/29%OT=22%CT=81%CU=31532%DS=1%G=Y%TM=6B3331E5)SEQ(SP=10
OS:4%GCD=1%ISR=10A%TI=Z%CI=Z%II=I%TS=21)SEQ(SP=FE%GCD=2%ISR=108%TI=Z%CI=Z%II=I
OS:%TS=22)WIN(W1=FE88)T5(R=Y%DF=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)T6(R=N)
"""


def test_pasted_fingerprint_becomes_an_entry():
    database = _database("Fingerprint Mój serwer\nClass Ja | Linux | 6.X | general purpose\n" + PRINTED)
    assert [line.text for line in database.references[0].tests] == [
        "SEQ(SP=E6-11C%GCD=1-6%ISR=F0-122%TI=Z%CI=Z%II=I%TS=1F-24)", "WIN(W1=FE88)",
        "T5(R=Y%DF=Y%T=3B-45%TG=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)", "T6(R=N)"]


def test_pasted_fingerprint_from_bad_conditions():
    """Wtedy nmap i pynmap piszą po jednym teście w wierszu i bez "OS:"."""
    database = _database("Fingerprint Router\nSCAN(V=0.8.0%G=N%TM=6B3331E5)\nIE(R=Y%DFI=N%TG=FF%CD=S)")
    assert [line.text for line in database.references[0].tests] == ["IE(R=Y%DFI=N%T=FA-104%TG=FF%CD=S)"]


@pytest.mark.parametrize("text", [PRINTED[:-12], PRINTED[:200], "OS:to nie jest odcisk"])
def test_pasted_fragment(text):
    with pytest.raises(OsDatabaseError, match="niekompletny odcisk, zaczyna się od"):
        _database("Fingerprint A\n" + text)


@pytest.mark.parametrize("seen, expected", [
    ([{"SP": "0", "ISR": "0", "GCD": "0"}], "SEQ(SP=0%GCD=0%ISR=0)"),
    ([{"SP": "3", "ISR": "10"}], "SEQ(SP=0-1B%ISR=0-28)"),
    ([{"GCD": "FA00"}, {"GCD": "1F400"}], "SEQ(GCD=FA00|1F400)"),
    ([{"GCD": "1"}, {"GCD": "6"}], "SEQ(GCD=1-6)"),
    ([{"TS": "7"}, {"TS": "8"}], "SEQ(TS=7|8)"),                 # prawdziwe tempo zegara
    ([{"TS": "21"}, {"TS": "20"}], "SEQ(TS=1E-23)"),
    ([{"TS": "U"}, {"TS": "21"}], "SEQ(TS=U|21)"),
    ([{"II": "I"}, {"II": "RI"}, {"II": "I"}], "SEQ(II=I|RI)"),
])
def test_values_the_system_draws_become_ranges(seen, expected):
    assert generalised(("SEQ", tests) for tests in seen) == [expected]


def test_guessed_and_exact_ttl():
    """Z daleka widać tylko TG, z bliska T. Wpis ma pasować do obu."""
    assert generalised([("IE", {"R": "Y", "T": "FE"}), ("IE", {"R": "Y", "TG": "40"})]) == \
        ["IE(R=Y%T=F9-103%TG=FF)"]


def test_entry_made_of_fingerprints_matches_them():
    rand = random.Random(8)
    for number in range(20):
        system = random_system(rand)
        found = [interrogate(Impostor(system, "10.1.2.3", seed)).fingerprint() for seed in range(4)]
        entry = generalised((line, tests) for one in found for line, tests in one.items())
        points = module._read(BUILTIN_OS_DB).split("\n\n")[1]
        database = _database(f"Fingerprint {number}\n" + "\n".join(entry), points=points)
        assert all(_names(database, one) == [(str(number), 1)] for one in found)


# ---------------------------------------------------------------------------
# Skąd wziąć bazę
# ---------------------------------------------------------------------------


@pytest.fixture
def no_nmap(monkeypatch):
    monkeypatch.setattr(module, "find_nmap_file", lambda name: None)


@pytest.fixture
def nmap(monkeypatch, tmp_path):
    path = tmp_path / "nmap-os-db"
    path.write_text(POINTS + "\nFingerprint Z nmapa\nOPS(R=N)\nT6(R=N)\n")
    monkeypatch.setattr(module, "find_nmap_file", lambda name: str(path) if name == path.name else None)


def test_builtin_database(no_nmap):
    database = load_os_database()
    check(database.references, str(BUILTIN_OS_DB))
    assert database.references[0].line > 1 and set(database.points) == set(module.LINES)


def test_every_builtin_entry_recognises_its_own_system(no_nmap):
    database = load_os_database()
    for reference in database.references:
        system = {line.name: dict(line.tests) for line in reference.tests}
        for seed in range(5):
            found = interrogate(Impostor(system, "10.1.2.3", seed)).fingerprint()
            assert reference.name in [match.reference.name for match in database.match(found)
                                      if match.is_perfect], (reference.name, seed)


@pytest.mark.parametrize("answers_ping", [True, False])
def test_builtin_entries_know_what_a_firewall_does(no_nmap, answers_ping):
    """Zapora przepuszcza zwykle SYN do otwartego portu, czasem ping, i nic więcej."""
    silent = {"T2", "T3", "T4", "T5", "T6", "T7", "U1", *(() if answers_ping else ("IE",))}
    database = load_os_database()
    for reference in database.references:
        if reference.name.startswith("lwIP"):        # drobne urządzenia nie mają zapory
            continue
        system = {line.name: {"R": "N"} if line.name in silent
                  else {test: value.replace("Y|N", "Y") if test == "R" else value
                        for test, value in line.tests} for line in reference.tests}
        found = interrogate(Impostor(system, "10.1.2.3")).fingerprint()
        assert reference.name in [match.reference.name for match in database.match(found)
                                  if match.is_perfect], reference.name


@pytest.mark.parametrize("answer", ["Y", "N"])
def test_macos_with_and_without_ecn(no_nmap, answer):
    """Ten sam obraz macOS 26.7.3 w CI raz zgadzał się na ECN, a raz konsekwentnie odmawiał."""
    database = load_os_database()
    macos, = (reference for reference in database.references if "macOS" in reference.name)
    system = {line.name: dict(line.tests) for line in macos.tests}
    system["ECN"]["CC"] = answer
    found = interrogate(Impostor(system, "10.1.2.3")).fingerprint()
    assert found["ECN"]["CC"] == answer
    assert database.match(found)[0].reference is macos and database.match(found)[0].is_perfect


def test_builtin_entries_have_classes_and_cpe(no_nmap):
    for reference in load_os_database().references:
        assert reference.classes, reference.name
        assert all(re.fullmatch(r"cpe:/[aoh]:[\w.%~-]+(:[\w.%~-]+)*", cpe)
                   for kind in reference.classes for cpe in kind.cpes)


def test_builtin_entries_complete_the_nmap_ones(nmap):
    database = load_os_database()
    names = [reference.name for reference in database.references]
    assert names[0] == "Z nmapa" and len(names) > 1
    assert set(database.points) == {"SEQ", "T5", "T6"}                       # wagi z nmapa


def test_given_database_replaces_all_others(nmap, tmp_path):
    path = tmp_path / "moja"
    path.write_text(POINTS + "\nFingerprint Mój\nT6(R=N)\n", encoding="utf-8")
    assert [reference.name for reference in load_os_database(str(path)).references] == ["Mój"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_own_entries_go_first(nmap, tmp_path, encoding, newline):
    """PowerShell zapisuje przekierowany tekst w UTF-16, a Notatnik z CRLF."""
    paths = [tmp_path / "pierwszy", tmp_path / "drugi"]
    for path in paths:
        text = f"Fingerprint Żółw {path.name}\nT6(R=N)\n"
        path.write_bytes(text.replace("\n", newline).encode(encoding))
    database = load_os_database(own=[str(path) for path in paths])
    assert [name for name, _ in _names(database, {"T6": {"R": "N"}})][:3] == \
        ["Żółw pierwszy", "Żółw drugi", "Z nmapa"]


MISTAKES = [
    ("Fingerprint A\nT6(R=N", "to nie jest linia testów"),
    ("\nFingerprint A\nT8(R=N)", "moja:LINE: nieznany test T8: T8(R=N)"),
    ("\nFingerprint A\nT6(R=N%X=1)", "moja:LINE: nieznany test X: T6(R=N%X=1)"),
    ("\nFingerprint A\nOPS(O1=M[5B4)", "moja:LINE: niedomknięty nawias w O1"),
    ("T6(R=N)", "nieznany wpis 'T6(R=N)'"),
]


@pytest.mark.parametrize("text, message", MISTAKES)
def test_mistakes_in_an_own_file(nmap, tmp_path, monkeypatch, text, message):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "moja").write_text(text, encoding="utf-8")
    with pytest.raises(OsDatabaseError, match=re.escape(message.replace("LINE", "2"))):
        load_os_database(own=["moja"])
    (tmp_path / "moja").write_text(f"{POINTS}\n{text}", encoding="utf-8")
    with pytest.raises(OsDatabaseError, match=re.escape(message.replace("LINE", "7"))):
        load_os_database("moja")


def test_missing_file(tmp_path):
    with pytest.raises(OsDatabaseError, match="nie udało się odczytać"):
        load_os_database(str(tmp_path / "nie ma"))
