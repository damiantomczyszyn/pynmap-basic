# Wykrywanie systemu (`-O`)

Standard TCP/IP nie rozstrzyga wszystkiego: jak duże ma być okno, w jakiej
kolejności stoją opcje, co odesłać na pakiet bez sensu. Każdy system robi to po
swojemu. `-O` wysyła 16 nietypowych pakietów i z odpowiedzi poznaje, z kim
rozmawia:

```
$ sudo python3 -m pynmap -n -O -p 80,81 10.80.0.2
PORT   STATE  SERVICE
80/tcp open   http
81/tcp closed hosts2-ns
MAC Address: 24:0A:C4:01:02:03 (Espressif)
Device type: specialized
Running: lwIP 2.X
OS CPE: cpe:/a:lwip_project:lwip:2
OS details: lwIP 2.1 - 2.2
Network Distance: 1 hop
```

To lwIP, stos TCP/IP z ESP32 i ESP8266, uruchomiony w sieci testowej
z ustawieniami ESP-IDF.

Jak to czytać:

| Zapis | Znaczenie |
|---|---|
| `Device type` | rodzaj sprzętu: `general purpose` to zwykły komputer |
| `Running` | system i wersja, tylko ogólnie |
| `OS details` | wszystko się zgadza z tymi wpisami w bazie |
| `Aggressive OS guesses: … (93%)` | nic nie pasuje idealnie, te są najbardziej podobne |
| `No exact OS matches for host` | bazie brakuje tego systemu |
| `Too many fingerprints match this host` | pasuje za dużo wpisów, żeby któryś wybrać |
| `Network Distance` | ile skoków do celu; `1 hop` to ta sama sieć |
| `OS CPE` | nazwa systemu, po której można szukać w bazach podatności |

Z `-v` widać też, jak długo cel działa (jeśli zdradza to jego zegar), jak trudno
zgadnąć jego numery sekwencyjne i jak numeruje pakiety.

**Czego potrzebuje.** Uprawnień takich jak `-sS`: roota na Linuksie albo Npcapa
na Windowsie. Na macOS jeszcze nie działa, ale sam macOS można rozpoznać z innego
komputera. Najlepszy wynik daje host z jednym portem otwartym i jednym zamkniętym,
więc nie zawężaj `-p` do samych otwartych. Gdy któregoś brakuje, program też
próbuje, ale ostrzega.

| Opcja | Co robi |
|---|---|
| `-A` | `-O`, `-sV`, `-sC` i `--traceroute` razem |
| `--osscan-guess` albo `--fuzzy` | gdy nic nie pasuje idealnie, pokaż najbardziej podobne |
| `--osscan-limit` | pomiń hosty bez pary portów otwarty i zamknięty |
| `--max-os-tries 1` | jedna próba, szybciej, ale mniej pewnie |
| `--osdb-add PLIK` | dołóż własne systemy |
| `--osdb PLIK` | użyj tylko tego pliku |

---

## Jak to działa

### Szesnaście pytań

| Sonda | Co wysyłamy | Co z tego wiadomo |
|---|---|---|
| S1–S6 | sześć zwykłych SYN do otwartego portu, co 100 ms, każdy z innymi opcjami | jakie opcje i okno cel podaje w odpowiedzi, jak szybko rosną jego liczniki |
| ECN | SYN z prośbą o Explicit Congestion Notification | czy zna to rozszerzenie |
| T2–T4 | do otwartego portu: pakiet bez flag, SYN+FIN+URG+PSH i samo ACK | czy odpowiada na pakiety bez sensu |
| T5–T7 | do zamkniętego: SYN, ACK i FIN+PSH+URG | jak wygląda jego odmowa |
| U1 | datagram UDP do zamkniętego portu | ile z niego odsyła w błędzie ICMP; stąd też odległość |
| IE1, IE2 | dwa pingi, pierwszy z kodem, którego nie ma w standardzie | czy powtarza ten kod w odpowiedzi |

Pakiety są takie same jak w nmapie (`os_probes.py`). Na inne pytania cel
odpowiedziałby inaczej i nie byłoby z czym tego porównać.

### Odcisk

Z odpowiedzi powstaje 13 wierszy z wartościami, głównie szesnastkowymi
(`os_fingerprint.py`). Tak trzy systemy odmawiają połączenia z zamkniętym portem:

```
Linux    T5(R=Y%DF=Y%T=40%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)
Windows  T5(R=Y%DF=Y%T=80%W=0%S=Z%A=S+%F=AR%O=%RD=0%Q=)
lwIP     T5(R=Y%DF=N%T=FF%W=8016%S=A%A=S+%F=AR%O=%RD=0%Q=)
```

Flagi są te same (ACK i RST), a reszta nie. Linux zaczyna od TTL 64, Windows od 128,
lwIP od 255. Okno przy odmowie nic nie znaczy i zwykle jest zerem, a lwIP podaje
prawdziwe i od wersji 2.1 przestawia w nim bajty: `8016` zamiast `1680`.

| Test | Znaczenie |
|---|---|
| `R` | czy cel odpowiedział |
| `T`, `TG` | początkowy TTL: policzony albo, gdy nie znamy odległości, zgadnięty |
| `DF`, `DFI` | czy zabrania dzielić pakiet na fragmenty |
| `W`, `W1`…`W6` | rozmiar okna |
| `O`, `O1`…`O6` | opcje TCP po kolei: `M5B4` to MSS 1460, `W7` skala okna, `S` SACK, `T11` zegary, `N` wypełnienie, `L` koniec listy |
| `S`, `A` | numer sekwencyjny i potwierdzenie: `Z` zero, `S` numer z naszego pakietu, `A` nasze potwierdzenie, plus oznacza o jeden więcej, `O` coś innego |
| `F` | flagi |
| `CC` | czy cel zgodził się na ECN |
| `RD`, `Q` | tekst dołączony do odmowy; bity, których nie powinno być |
| `SP`, `GCD`, `ISR` | jak cel wybiera numery sekwencyjne: rozrzut, wspólny dzielnik i tempo |
| `TI`, `CI`, `II` | jak numeruje pakiety w odpowiedziach na S1–S6, T5–T7 i ping: `Z` zera, `I` po kolei, `RI` nierównymi krokami, `RD` losowo |
| `SS` | czy TCP i ICMP mają wspólny licznik |
| `TS` | tempo zegara: `A` to 1000 tyknięć na sekundę, `8` 250, `7` 100, `U` brak zegara |
| `IPL`, `UN`, `RIPL`, `RID`, `RIPCK`, `RUCK`, `RUD` | ile naszego datagramu wróciło w błędzie ICMP i czy nietknięte (`G`) |
| `CD` | kod w odpowiedzi na ping |

### Dopasowanie

Każdy test ma wagę. Dokładność wpisu to suma wag testów, które się zgadzają,
podzielona przez sumę wag wszystkich, które są i w bazie, i w odcisku (`os_db.py`).
Poniżej 85% wpis się nie liczy.

Jeden zgubiony pakiet zmienia odcisk, dlatego przy niepełnej zgodności program pyta
jeszcze raz, razem najwyżej pięć razy. Gdy warunki są złe, na przykład host nie ma
zamkniętego portu, tylko dwa.

| Cel | Czas |
|---|---|
| jest w bazie | 1,2 s |
| nie ma go w bazie | 11 s |
| nie ma go w bazie i brakuje któregoś portu | 3 s |
| 60 hostów, wszystkie w bazie | 1,2 s, a z bazą nmapa 2,1 s |

---

## Baza odcisków

| Sytuacja | Baza |
|---|---|
| nmapa nie ma w systemie | wbudowana: 17 wpisów |
| nmap jest zainstalowany | jego `nmap-os-db`, ok. 6000 wpisów, uzupełniony o wbudowaną |
| `--osdb-add PLIK` | jedna z powyższych i Twój plik |
| `--osdb PLIK` | tylko ten plik |

Wbudowaną (`pynmap/os-db`) zmierzyliśmy sami. Zna mało systemów, za to nowe:
Linuksa 6.18 nie rozpoznaje na przykład nawet nmap 7.98.

| System | Wersje | Na czym zmierzone |
|---|---|---|
| Linux | 2.6.24 – 7.4, w ośmiu grupach | prawie 90 jąder w maszynach wirtualnych |
| Windows | 11 25H2, Server 2022 i 2025 | prawdziwe systemy w CI |
| macOS | 15 i 26 | prawdziwe systemy w CI, Intel i Apple Silicon |
| FreeBSD | 14 i 15 | maszyny wirtualne w CI |
| lwIP | 2.0 – 2.2 | program pod Linuksem, 30 zestawów ustawień, m.in. z ESP-IDF, ESPHome, Arduino i SDK układów BK72xx, RTL87xx i RP2040 |

**Czego nie sprawdziliśmy.** Prawdziwego ESP32: lwIP miał jego ustawienia, ale
działał jako program. Windowsa 10 nie mieliśmy gdzie uruchomić, więc wychodzi jako
zgadywany Windows 11.

### Jak często trafia

Wzięliśmy odciski z bazy nmapa 7.98 i sprawdziliśmy, czy najbardziej podobny wpis
z wbudowanej wskazuje właściwy system. Dokładnie tych wersji przeważnie nie zna, więc
zwykle jest to zgadywanie. „Za zaporą" znaczy, że przechodzi tylko SYN do otwartego
portu i ping.

| System | Trafia | Za zaporą |
|---|---|---|
| macOS 11 i nowszy | 100% | 100% |
| Linux 3 i nowszy, Android | 92% | 89% |
| Windows 10, 11 i Server 2016 – 2022 | 85% | 70% |
| iPhone i iPad, wychodzą jako macOS | 88% | 17% |
| FreeBSD 11 – 14 | 82% | 67% |
| urządzenia z lwIP | 82% | 0% |
| Windows 7 i 8 | 69% | 48% |
| Windows XP | 9% | 1% |

Drukarki, przełączniki, kamery i stare systemy (3035 odcisków) w 83% nie pasują do
niczego, a w 13% wychodzą jako Linux i zwykle nim są.

---

## Własne urządzenie, krok po kroku

Załóżmy, że masz ESP32 z niestandardowymi ustawieniami sieci.

**1. Zbierz odcisk.** Podaj port otwarty i zamknięty:

```
$ sudo python3 -m pynmap -n -O -p 80,81 192.168.1.50
PORT   STATE  SERVICE
80/tcp open   http
81/tcp closed hosts2-ns
MAC Address: 24:0A:C4:01:02:03 (Espressif)
No exact OS matches for host. Podobne pokaże --osscan-guess. Jeśli wiesz, co to za system, dopisz go do własnej bazy (--osdb-add):
TCP/IP fingerprint:
OS:SCAN(V=0.8.0%E=4%D=12/29%OT=80%CT=81%CU=37085%DS=1%G=Y%TM=6B336060)SEQ(S
OS:P=103%GCD=1%ISR=109%TI=I%CI=I%II=I%TS=U)SEQ(SP=106%GCD=1%ISR=109%TI=I%CI
...
OS:PL=38%UN=0%RIPL=G%RID=G%RIPCK=G%RUCK=G%RUD=G)IE(R=Y%DFI=S%T=FF%CD=S)
```

Gdy program znalazł system, a chcesz go nazwać dokładniej, odcisk pokaże `-vv`.

**2. Zapisz go** w pliku, na przykład `moje-systemy.txt`. Nad wklejonym odciskiem
dopisz nazwę i rodzaj:

```
Fingerprint Moja stacja pogody
Class Espressif | ESP-IDF | 5.X | specialized
OS:SCAN(V=0.8.0%E=4%D=12/29%OT=80%CT=81%CU=37085%DS=1%G=Y%TM=6B336060)SEQ(S
OS:P=103%GCD=1%ISR=109%TI=I%CI=I%II=I%TS=U)SEQ(SP=106%GCD=1%ISR=109%TI=I%CI
...
OS:PL=38%UN=0%RIPL=G%RID=G%RIPCK=G%RUCK=G%RUD=G)IE(R=Y%DFI=S%T=FF%CD=S)
```

Skopiuj wszystkie wiersze `OS:`. Liczb, które urządzenie losuje, nie trzeba
poprawiać: program sam zamieni je w zakresy.

**3. Skanuj z tym plikiem:**

```
$ sudo python3 -m pynmap -n -O --osdb-add moje-systemy.txt -p 80,81 192.168.1.50
MAC Address: 24:0A:C4:01:02:03 (Espressif)
Device type: specialized
Running: Espressif ESP-IDF 5.X
OS details: Moja stacja pogody
Network Distance: 1 hop
```

Jeśli odcisk na ekranie nie zaczyna się od `OS:`, warunki były złe i nie warto go
zapisywać. Powód jest w wierszu `OS fingerprint not ideal because`.

Wszystkie urządzenia z tym samym oprogramowaniem dają ten sam odcisk, więc `-O` nie
odróżni dwóch takich czujników. Zrobi to [`-sV`](wykrywanie-wersji.md) albo
[skrypt](skrypty.md).

---

## Format pliku

| Wiersz | Znaczenie |
|---|---|
| `Fingerprint nazwa` | początek wpisu; wpisy oddziela pusty wiersz |
| `Class producent \| rodzina \| wersja \| rodzaj` | trafia do `Running` i `Device type`; może być kilka |
| `CPE cpe:/o:producent:system:wersja` | po `Class`, można pominąć |
| `OS:…` | odcisk skopiowany z ekranu |
| `T5(R=Y%DF=N%W=0)` | albo same testy; tych, których nie podasz, program nie sprawdzi |
| `MatchPoints` | wagi testów, tylko w pliku dla `--osdb`; najprościej skopiować je z `pynmap/os-db` |

W testach zamiast wartości może stać wyrażenie:

| Wyrażenie | Pasuje do |
|---|---|
| `W=1680\|16D0` | jednej z tych wartości |
| `SP=E8-10C` | liczby z tego zakresu, szesnastkowo |
| `GCD=<7`, `UN=>0` | mniejszej, większej |
| `O=M[218-5B4]ST11NW[5\|6]` | tekstu, w którym zmienia się tylko część w nawiasach |

Plik ma format bazy nmapa, więc wpisy złożone z samych testów działają w obu
programach. Zakresy w nawiasach rozumie nmap od wersji 7.95.

---

## Zanim zapytasz

- **Wynik mówi o stosie TCP/IP, nie o produkcie.** Android, router, NAS i telewizor
  wyjdą jako Linux. Co to za urządzenie, prędzej powie producent z adresu MAC, `-sV`
  albo `-sC`.
- **Odpowiadać może ktoś inny.** Przy przekierowaniu portów, za równoważeniem
  obciążenia albo za zaporą, która sama odmawia, odcisk jest zlepkiem dwóch systemów.
- **To widać.** Takich pakietów nie wysyła żaden zwykły program, więc IDS je rozpozna.
- **Delikatny sprzęt.** Sondy T2–T7 są celowo bez sensu i słabo napisany stos może
  się na nich zawiesić. W instalacji, od której coś zależy, skanuj w oknie serwisowym.

---

## Różnice względem nmapa

Z tą samą bazą wynik jest ten sam. `ci/impostor_host.py` udaje w sieci testowej 144
hosty: połowa odpowiada według losowych wpisów z bazy nmapa, połowa zachowuje się
w sposób zmyślony. `ci/nmap_diff.py` porównuje dla każdego odcisk, dopasowania i to,
co widać na ekranie. Poza tym Linux, macOS i Windows rozpoznają w CI same siebie,
a dwa ostatnie także za własną zaporą.

Świadome różnice:

- Licznik numerów pakietów ma 16 bitów i czasem się przewija. nmap bierze to za
  numery losowe, tutaj liczy się prawdziwy przyrost.
- Dwóch różnych odpowiedzi z tym samym numerem pakietu nie uznajemy za powtórkę
  jednej, jak robi to nmap.
- Nieznana opcja TCP jest pomijana. nmap gubi się na niej i czyta śmieci.
- Czasu pracy (`Uptime guess`) nie podajemy, gdy zegar celu stoi albo jest losowany,
  jak w nowszych Linuksach. nmap pisze wtedy, że host dopiero co wystartował.
- W `-oX` liczniki pochodzą z tej samej próby co dopasowanie, a w nmapie z ostatniej.
- `OS fingerprint not ideal because` wymienia wszystkie powody, a nie tylko pierwszy.
- Host, który nie odpowiedział na żadną sondę, nie pasuje do żadnego systemu. W małej
  bazie nmap wypisałby wszystkie, które potrafią milczeć.
- Zamiast prośby o wysłanie odcisku na nmap.org jest podpowiedź, jak dopisać go
  u siebie.
