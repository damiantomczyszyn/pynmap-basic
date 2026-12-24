# pynmap-basic

Skaner portów **nmapa napisany od nowa w Pythonie**: te same opcje, te same
algorytmy, bez zależności. Projekt edukacyjny, z drugą implementacją silnika
w C do porównania.

```
$ sudo python3 -m pynmap -sS -T4 --reason -n -p 1-1100,3306 10.99.0.2
Starting pynmap-basic 0.2.0 ( https://github.com/damiantomczyszyn/pynmap-basic ) at 2026-12-24 20:17 UTC
pynmap-basic scan report for 10.99.0.2
Host is up, received arp-response (0.00017s latency).
Not shown: 1006 filtered tcp ports (no-response), 4 filtered tcp ports (admin-prohibited), 88 closed tcp ports (reset)
PORT     STATE SERVICE REASON
22/tcp   open  ssh     syn-ack ttl 64
80/tcp   open  http    syn-ack ttl 64
3306/tcp open  mysql   syn-ack ttl 64
MAC Address: 82:3A:F3:F5:51:9C (Unknown)

pynmap-basic done: 1 IP address (1 host up) scanned in 3.75 seconds
```

Wyniki porównuje z prawdziwym nmapem test w CI:
[Zgodność z nmapem](#zgodność-z-nmapem).

---

## ⚠️ Zanim uruchomisz

**Skanuj wyłącznie hosty, których jesteś właścicielem albo na które masz
pisemną zgodę właściciela.** Skanowanie obcej infrastruktury bez zgody może
naruszać art. 267 k.k. i regulaminy dostawców. Do nauki użyj własnego
homelabu albo `scanme.nmap.org` (host udostępniony przez autorów nmapa
właśnie do tego celu, z limitem kilku skanów dziennie).

To narzędzie edukacyjne. Do pracy używaj nmapa: jest przetestowany na
milionach hostów i ma wszystkie tryby, których tu nie ma.

---

## Instalacja

Wystarczy Python 3.10 lub nowszy. Nie ma żadnych zależności.

```bash
git clone https://github.com/damiantomczyszyn/pynmap-basic.git
```

```bash
cd pynmap-basic && python3 -m pynmap --help
```

Można też zainstalować polecenie `pynmap` przez `pip install -e .`

### Uprawnienia

Bez uprawnień działają `-sT` i wykrywanie hostów przez `connect()`. Skany
surowymi pakietami i ARP wymagają Linuksa oraz `CAP_NET_RAW`, czyli `sudo`
albo polecenia poniżej. Bez podanego typu skanu program sam wybiera: `-sS`
z uprawnieniami, `-sT` bez nich.

```bash
sudo setcap cap_net_raw+ep "$(readlink -f "$(which python3)")"
```

To nadaje uprawnienie **całemu interpreterowi**, więc każdy skrypt Pythona
będzie mógł otwierać surowe sockety. Na maszynie współdzielonej lepsze jest
`sudo`.

### Windows i macOS

| | `-sT` | wykrywanie hostów | skany surowe (`-sS`, `-sA`, …) |
|---|---|---|---|
| Linux | działa | ARP, ICMP i TCP; bez uprawnień `connect()` | z `CAP_NET_RAW` |
| Windows | działa | ARP w sieci lokalnej, dalej `connect()` | **niedostępne** |
| macOS | działa | `connect()` | **niedostępne** |

Poza Linuksem skany surowe od razu odmawiają, z podaniem powodu. Uprawnienia
administratora nic tu nie zmieniają: Windows blokuje wysyłanie segmentów TCP
przez surowe sockety, a macOS nie przekazuje im odebranych, więc każdy port
wychodziłby jako `filtered`. nmap używa na tych systemach Npcapa i `/dev/bpf`.

Wykrywanie przez `connect()` pyta porty 80 i 443. Host, który blokuje oba,
wygląda na martwy, tak samo jak w nmapie bez uprawnień. `-Pn` skanuje go mimo
to, a `-PS22,8080` pyta inne porty. Na Windowsie w sieci lokalnej tego problemu
nie ma, bo o adres MAC pytamy tam przez funkcję systemową `SendARP`.

Na Windowsie `-sT` wyłącza ponawianie SYN przez system. Windows ponawia SYN
także po odmowie, więc `connect()` do zamkniętego portu zgłasza błąd dopiero
po dwóch sekundach (zmierzone: 2005–2030 ms, bez ponowień 0,1–0,2 ms). Skaner
tyle nie czeka i zamknięty port wychodziłby jako `filtered`. Wymaga to Windows
10 1709 lub nowszego; na starszym zamknięte porty mogą wyglądać na filtrowane.

CI sprawdza to na prawdziwym Windowsie i macOS. Jeśli u Ciebie wynik się nie
zgadza, uruchom diagnostykę. Mierzy, co system zgłasza dla `connect()`,
i skanuje na `localhost` porty, których stan sama ustawiła:

```bash
python3 ci/platform_probe.py
```

---

## Użycie

Opcje nazywają się jak w nmapie, więc polecenia przekładają się wprost. Domyślnie
program robi to samo co nmap: sprawdza, czy host żyje, i skanuje 1000
najpopularniejszych portów.

```bash
# które hosty żyją w sieci domowej
sudo python3 -m pynmap -sn 192.168.1.0/24

# otwarte porty na całej sieci, szybko
sudo python3 -m pynmap -sS -p 1-1000 --open -T4 192.168.1.0/24

# to samo na Windowsie albo bez uprawnień
python3 -m pynmap -sT -p 1-1000 --open -T4 192.168.1.0/24

# jeden host, wszystkie porty
python3 -m pynmap -sT -p- 192.168.1.10

# delikatnie: urządzenie IoT, które gubi się przy szybkim skanie
python3 -m pynmap -sT -F --max-rate 20 192.168.1.42

# co przepuszcza firewall
sudo python3 -m pynmap -sA -p 1-1024 --reason 192.168.1.1

# raport dla innych narzędzi, np. ndiff albo python-libnmap
sudo python3 -m pynmap -sS -oA raport 192.168.1.10
```

| Grupa | Opcje |
|---|---|
| Cele | `10.0.0.1`, `10.0.0.0/24`, `10.0.0-3.1-50`, `nazwa.pl/28`, `-iL`, `--exclude`, `--excludefile`, `-6`, `-n`, `-R`, `--resolve-all` |
| Wykrywanie hostów | `-sn`, `-sL`, `-Pn`, `-PE`, `-PP`, `-PS`, `-PA`, `--disable-arp-ping` |
| Typ skanu | `-sS`, `-sT`, `-sA`, `-sW`, `-sF`, `-sN`, `-sX`, `-sM`, `--scanflags` |
| Porty | `-p`, `-F`, `--top-ports`, `--exclude-ports`, `-r` |
| Tempo | `-T0`…`-T5`, `--min-rate`, `--max-rate`, `--max-retries`, `--host-timeout`, `--scan-delay`, `--max-scan-delay`, `--{initial,min,max}-rtt-timeout`, `--{min,max}-parallelism`, `--{min,max}-hostgroup` |
| Pakiety | `-g`, `-S`, `--ttl` |
| Wyjście | `--open`, `--reason`, `-v`, `-oN`, `-oG`, `-oX`, `-oJ`, `-oA`, `--append-output` |

Opis każdej: `python3 -m pynmap --help`. Znaczenie stanów i powodów:
[`docs/port-states.md`](docs/port-states.md).

**Baza usług.** Nazwy usług i kolejność `--top-ports` pochodzą z pliku
`nmap-services`, jeśli w systemie jest nmap, a bez niego z wbudowanej listy
176 portów. Plik nmapa nie jest częścią tego repozytorium, bo ma własną
licencję. Inny plik można wskazać opcją `--services`. Nazwy producentów kart
sieciowych też pochodzą z plików systemowych, a bez nich przy adresie MAC jest
`(Unknown)`.

---

## Zgodność z nmapem

`ci/nmap_diff.py` stawia odizolowaną sieć z hostem, którego porty zachowują
się na rozmaite sposoby (usługi, RST, DROP, osiem rodzajów REJECT), uruchamia
nmapa i pynmap **tymi samymi poleceniami** i porównuje wyniki `-oX`: stan
i powód każdego portu, wykryte hosty, rozwinięte cele i listy portów oraz czas.
Sprawdza też nasz XML ze schematem nmapa (`nmap.dtd`).

**32 z 32 scenariuszy zgodne**, zarówno z nmapem 7.94, jak i 7.98. Test chodzi
w CI, a skan wyraźnie wolniejszy niż w nmapie też go oblewa.

| Skan (czas w sekundach) | nmap | pynmap |
|---|---|---|
| `-sS -T4 -p 1-1200`, 1000 portów za DROP | 3,7 | 3,7 |
| `-sS -T3`, 100 cichych portów, bez pingu | 21,1 | 21,0 |
| `-sn` na `/24` (ARP) | 1,9 | 1,2 |
| `-sS -p 1-1000 --open -T4` na `/24` | 5,4 | 4,6 |

Świadome różnice:

- port, który przyjmuje połączenie i od razu je zrywa, jest w `-sT` otwarty
  (nmap pisze „Strange read error" i ponawia),
- `--max-rate` nie pozwala nadrabiać dłuższej ciszy jedną serią pakietów,
- błędne `--scanflags` to błąd, a nie pakiety bez flag,
- adres podany dwa razy jest skanowany raz,
- `-oX` podpisuje się jako `pynmap-basic`, a nie `nmap` (jedyne odstępstwo
  od `nmap.dtd`),
- Ctrl+C wypisuje to, co już zmierzono.

---

## Wypróbuj bez instalacji

| Gdzie | Co dostajesz | Czego nie dostajesz |
|---|---|---|
| **[Demo w przeglądarce](https://damiantomczyszyn.github.io/pynmap-basic/)** | Estymator RTT, okno zatłoczenia i budowanie pakietów SYN, policzone przez ten sam kod przez Pyodide. Plus wynik ostatniego skanu z CI. | Skanowania: przeglądarka nie ma socketów. |
| **Codespaces** (`Code → Codespaces`) | Pełny skaner z `-sS` w terminalu w przeglądarce. | Nic, to zwykły Linux. 120 core-godzin/mies. na koncie Free. |
| **[GitHub Actions](https://github.com/damiantomczyszyn/pynmap-basic/actions)** | Skan nginxa i redisa w kontenerach oraz porównanie z nmapem. | Interaktywności: odpala się na push. |

Dlaczego nie zwykły hosting: [`docs/darmowy-hosting.md`](docs/darmowy-hosting.md).

---

## Jak to działa

```
cele ─> wykrywanie hostów ─> odwrotny DNS ─> skan portów ─> raport hosta
        ARP / ICMP / TCP     tylko żywe      grupami
```

Jeden silnik (`engine.py`) kolejkuje sondy, ponawia je i steruje tempem.
Rodzaje skanów mówią mu tylko, jak wysłać sondę i jak zrozumieć odpowiedź.

```
pynmap/
  cli.py           opcje wiersza poleceń                       <- nmap.cc
  session.py       przebieg skanu, grupy hostów                <- nmap_main()
  targets.py       cele: CIDR, zakresy, DNS                    <- TargetGroup.cc, targets.cc
  discovery.py     wykrywanie hostów: ARP, ICMP, TCP           <- targets.cc
  engine.py        kolejki, retransmisje, tempo                <- scan_engine.cc
  timing.py        estymator RTT, okno zatłoczenia             <- timing.cc
  scan_connect.py  -sT przez nieblokujące connect()            <- scan_engine_connect.cc
  scan_raw.py      -sS -sA -sW -sF -sN -sX -sM                 <- scan_engine_raw.cc
  tcpip.py bpf.py  budowanie i czytanie pakietów, filtr jądra  <- tcpip.cc, libnetutil/
  output.py        ekran, -oN, -oG, -oX, -oJ                   <- output.cc
  ports.py services.py vendors.py constants.py winsock.py

c_reference/       silnik -sT w C11, do porównania
ci/                porównanie z nmapem, skan kontenerów, diagnostyka systemu
docs/              architektura nmapa, stany portów, C a Python, plan rozwoju
tests/             testy (pytest); simnet.py to symulowana sieć z wirtualnym zegarem
```

Od czego zacząć czytanie: [`docs/nmap-architecture.md`](docs/nmap-architecture.md)
opisuje silnik nmapa, a nagłówek `engine.py` drogę portu przez kolejki.

### Python a C

`c_reference/connect_scan.c` to silnik `-sT` napisany drugi raz w C11: te same
zasady i stałe, te same wyniki.

| `-sT -T4` na `127.0.0.1` | C | Python | nmap |
|---|---|---|---|
| 1024 porty, cały proces | 6 ms | 111 ms | 25 ms |
| 65 535 portów, sam skan | 0,31 s | 2,3 s | 0,38 s |

W prawdziwej sieci ta różnica znika, bo o czasie decydują timeouty i RTT
(patrz tabela wyżej).
Szczegóły: [`docs/c-vs-python.md`](docs/c-vs-python.md).

---

## Testy

```bash
pip install pytest
```

```bash
python3 -m pytest tests/
```

Testy surowych socketów są pomijane bez `CAP_NET_RAW`. Porównanie z nmapem
wymaga roota oraz pakietów `nmap`, `nftables` i `iproute2`:

```bash
sudo python3 ci/nmap_diff.py
```

Na każdy push CI uruchamia testy na Linuksie (Python 3.10 i 3.13, zwykły
użytkownik i root), Windowsie i macOS, porównanie z nmapem, skan prawdziwych
usług w kontenerach oraz kompilację wersji C z AddressSanitizerem.

---

## Czego tu nie ma

- skanu UDP (`-sU`), SCTP i protokołów IP, idle scanu,
- wykrywania wersji (`-sV`) i systemu (`-O`), skryptów NSE,
- IPv6 w skanach surowych (`-sT` obsługuje oba protokoły),
- skanów surowych poza Linuksem,
- fragmentacji, wabików i innych technik unikania wykrycia.

Program na opcję nmapa, której nie zna, odpowiada, czego mu brakuje. Plan
rozwoju: [`docs/rozszerzenia.md`](docs/rozszerzenia.md).

---

## Licencja

Kod w tym repozytorium: **MIT** (patrz [`LICENSE`](LICENSE)).

Napisany od zera. Z nmapa pochodzą **algorytmy i stałe** (estymator RTT,
zasady retransmisji i sterowania tempem, tabele `errno` i ICMP → stan portu),
odtworzone na podstawie publicznie dostępnych źródeł. Żaden kod źródłowy
nmapa nie został skopiowany, podobnie jak żaden z jego plików danych.

nmap ma własną licencję (NPSL): [nmap.org/npsl](https://nmap.org/npsl/).

## Źródła

- `https://github.com/nmap/nmap` — źródła nmapa
- `https://nmap.org/book/man-port-scanning-techniques.html` — techniki skanowania
- `https://nmap.org/book/man-performance.html` — timing i wydajność
- RFC 9293 (TCP), RFC 792 (ICMP), RFC 826 (ARP)
- RFC 6298 — algorytm RTO w TCP (Jacobson/Karels)
- RFC 5681 — slow start i congestion avoidance
