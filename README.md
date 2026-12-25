# pynmap-basic

Skaner portów **nmapa napisany od nowa w Pythonie**: te same opcje, te same
algorytmy, bez zależności. Projekt edukacyjny, z drugą implementacją silnika
w C do porównania.

```
$ sudo python3 -m pynmap -sS -sV -T4 -n -p 22,53,80,443,3306,6379,8404 10.98.0.2
Starting pynmap-basic 0.4.0 ( https://github.com/damiantomczyszyn/pynmap-basic ) at 2026-12-25 04:15 UTC
pynmap-basic scan report for 10.98.0.2
Host is up (0.00023s latency).
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 10.2p1 Ubuntu 2ubuntu3.8 (Ubuntu Linux; protocol 2.0)
53/tcp   open  domain   ISC BIND 9.20.24-1ubuntu0.5 (Ubuntu Linux)
80/tcp   open  http     nginx 1.28.3
443/tcp  open  ssl/http nginx 1.28.3
3306/tcp open  mysql    MariaDB (unauthorized)
6379/tcp open  redis    Redis key-value store 8.0.5
8404/tcp open  http     HAProxy (statistics page)
MAC Address: F2:02:E6:8D:41:57 (Unknown)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

pynmap-basic done: 1 IP address (1 host up) scanned in 12.11 seconds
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

Bez uprawnień działają `-sT`, `-sU` i wykrywanie hostów przez `connect()`.
Skany surowymi pakietami i ARP wymagają Linuksa oraz `CAP_NET_RAW`, czyli
`sudo` albo polecenia poniżej. Bez podanego typu skanu program sam wybiera:
`-sS` z uprawnieniami, `-sT` bez nich.

```bash
sudo setcap cap_net_raw+ep "$(readlink -f "$(which python3)")"
```

To nadaje uprawnienie **całemu interpreterowi**, więc każdy skrypt Pythona
będzie mógł otwierać surowe sockety. Na maszynie współdzielonej lepsze jest
`sudo`.

### Windows i macOS

| | `-sT` i `-sU` | wykrywanie hostów | skany surowe (`-sS`, `-sA`, …) |
|---|---|---|---|
| Linux | działają | ARP, ICMP i TCP; bez uprawnień `connect()` | z `CAP_NET_RAW` |
| Windows | działają | ARP w sieci lokalnej, dalej `connect()` | **niedostępne** |
| macOS | działają | `connect()` | **niedostępne** |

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
zgadza, uruchom diagnostykę. Mierzy, co system zgłasza dla `connect()` i UDP,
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

# co działa na otwartych portach: program, wersja, urządzenie
python3 -m pynmap -sT -sV 192.168.1.10

# usługi UDP: DNS, SNMP, mDNS, CoAP, KNX, żarówki i gniazdka Wi-Fi
python3 -m pynmap -sU -F 192.168.1.10

# delikatnie: urządzenie IoT, które gubi się przy szybkim skanie
python3 -m pynmap -sT -F --max-rate 20 192.168.1.42

# co przepuszcza firewall
sudo python3 -m pynmap -sA -p 1-1024 --reason 192.168.1.1

# każdy wysłany i odebrany pakiet, do nauki
sudo python3 -m pynmap -sS -p 22,80 --packet-trace 192.168.1.1

# raport dla innych narzędzi, np. ndiff albo python-libnmap
sudo python3 -m pynmap -sS -oA raport 192.168.1.10
```

| Grupa | Opcje |
|---|---|
| Cele | `10.0.0.1`, `10.0.0.0/24`, `10.0.0-3.1-50`, `nazwa.pl/28`, `-iL`, `--exclude`, `--excludefile`, `-6`, `-n`, `-R`, `--resolve-all` |
| Wykrywanie hostów | `-sn`, `-sL`, `-Pn`, `-PE`, `-PP`, `-PS`, `-PA`, `-PU`, `--disable-arp-ping` |
| Typ skanu | `-sS`, `-sT`, `-sU`, `-sA`, `-sW`, `-sF`, `-sN`, `-sX`, `-sM`, `--scanflags`; `-sU` można łączyć z jednym skanem TCP |
| Porty | `-p 22,80-90`, `-p T:22,U:53`, `-p ssh,http*`, `-F`, `--top-ports`, `--exclude-ports`, `-r` |
| Usługi i wersje | `-sV`, `--version-intensity`, `--version-light`, `--version-all`, `--version-trace`, `--allports`, `--versiondb`, `--versiondb-add` |
| Tempo | `-T0`…`-T5`, `--min-rate`, `--max-rate`, `--max-retries`, `--host-timeout`, `--scan-delay`, `--max-scan-delay`, `--{initial,min,max}-rtt-timeout`, `--{min,max}-parallelism`, `--{min,max}-hostgroup`, `--defeat-icmp-ratelimit` |
| Pakiety | `-g`, `-S`, `--ttl` |
| Podgląd | Enter w trakcie skanu, `--stats-every`, `--noninteractive`, `--packet-trace` |
| Wyjście | `--open`, `--reason`, `-v`, `-oN`, `-oG`, `-oX`, `-oJ`, `-oA`, `--append-output` |

Opis każdej: `python3 -m pynmap --help`. Znaczenie stanów i powodów:
[`docs/port-states.md`](docs/port-states.md).

**Długi skan?** Naciśnij Enter, a program powie, co robi i kiedy skończy.

**Baza usług.** Nazwy usług i kolejność `--top-ports` pochodzą z pliku
`nmap-services`, jeśli w systemie jest nmap, a bez niego z wbudowanej listy
198 portów TCP i 102 UDP. Plik nmapa nie jest częścią tego repozytorium, bo ma własną
licencję. Inny plik można wskazać opcją `--services`. Nazwy producentów kart
sieciowych też pochodzą z plików systemowych, a bez nich przy adresie MAC jest
`(Unknown)`.

---

## Usługi i ich wersje

`-sV` pyta otwarte porty, co na nich działa: łączy się, słucha, zadaje kolejne
pytania i porównuje odpowiedzi z bazą wzorców. Wykrywa też usługi wewnątrz TLS
i sprawdza, czy port `open|filtered` jest po prostu otwarty.

Wbudowana baza jest napisana od zera i zna 270 odpowiedzi: popularne serwery,
a najlepiej dom i IoT (Home Assistant, ESPHome, MQTT, Shelly, Tasmota, kamery,
sterowniki PLC). Jeśli w systemie jest nmap, program używa jego bazy, a wbudowana
ją uzupełnia. Własne urządzenie, na przykład z ESP32, dopiszesz w dwóch wierszach:

```bash
python3 -m pynmap -sT -sV --versiondb-add moje-urzadzenia.txt 192.168.1.50
```

Jak to działa, ile trwa i jak napisać taki plik:
[`docs/wykrywanie-wersji.md`](docs/wykrywanie-wersji.md).

---

## Skan UDP

W TCP za zamknięty i otwarty port odpowiada jądro. W UDP jest inaczej, i stąd
trzy rzeczy, które warto wiedzieć przed pierwszym `-sU`.

**Nie wymaga uprawnień**, także na Windowsie i macOS. nmap wysyła tu surowe
pakiety, więc potrzebuje roota albo Npcapa. Zwykłe gniazdo UDP dostaje od
systemu błąd ICMP, który wywołało, i to wystarcza.

**`open|filtered` znaczy „cisza".** Port milczy, bo firewall wyrzucił pytanie
albo usługa go nie zrozumiała. Żeby tego drugiego było jak najmniej, 49 portów
dostaje pytanie we własnym protokole (`udp_payloads.py`): od DNS i SNMP, przez
VPN-y, po KNX, CoAP oraz sprzęt Kasa, Tapo, WiZ, LIFX, Xiaomi i Yeelight.

**Bywa powolny, i tego nie da się obejść.** Linux wysyła jednemu odbiorcy jeden
błąd ICMP na sekundę, więc 1000 zamkniętych portów to kwadrans. Program mówi
wtedy, ile zostało. Porty milczące niczego nie kosztują, a otwarte widać od razu.

nmap w takiej sytuacji zgaduje, a `pynmap` czeka, aż cel będzie miał z czego
odpowiedzieć (`icmp_budget.py`). Host z dwunastoma usługami i domyślnym limitem
Linuksa, `-sU -F`:

| | nmap 7.94 `-T3` | nmap 7.94 `-T4` | pynmap `-T4` |
|---|---|---|---|
| zamknięte porty podane jako `open\|filtered` | 39 z 87 | 30 z 87 | **0 z 87** |
| znalezione usługi | 11 | 11 | 12 |
| czas | 45 s | 55 s | 83 s |

Jeśli liczą się tylko otwarte porty, `--defeat-icmp-ratelimit` kończy w dwie
sekundy, a resztę opisuje uczciwie jako `closed|filtered`.

---

## Zgodność z nmapem

`ci/nmap_diff.py` stawia odizolowaną sieć z hostem, którego porty TCP i UDP
zachowują się na rozmaite sposoby (usługi, odmowy, DROP, osiem rodzajów
REJECT), uruchamia nmapa i pynmap **tymi samymi poleceniami** i porównuje wyniki
`-oX`: stan i powód każdego portu, wykryte hosty, rozwinięte cele i listy portów
oraz czas. Drugi host udaje 250 usług, dla których porównywane jest wszystko, co
`-sV` o nich mówi. Test sprawdza też ślad pakietów i nasz XML ze schematem nmapa
(`nmap.dtd`).

**53 z 53 scenariuszy zgodnych**, zarówno z nmapem 7.94, jak i 7.98. Test chodzi
w CI, a skan wyraźnie wolniejszy niż w nmapie też go oblewa.

| Skan (czas w sekundach) | nmap | pynmap |
|---|---|---|
| `-sS -T4 -p 1-1200`, 1000 portów za DROP | 3,7 | 3,7 |
| `-sS -T3`, 100 cichych portów, bez pingu | 21,1 | 21,0 |
| `-sn` na `/24` (ARP) | 1,9 | 1,2 |
| `-sS -p 1-1000 --open -T4` na `/24` | 5,4 | 4,6 |
| `-sU -T4`, 140 portów, cel bez limitu ICMP | 1,4 | 1,8 |
| `-sV -T5`, 218 usług | 16,2 | 17,6 |

Świadome różnice:

- `-sU` nie zgaduje na celach z limitem ICMP (tabela wyżej) i działa bez roota,
- `-sV` nie uruchamia skryptów i pokazuje nierozpoznane odpowiedzi
  ([pełna lista](docs/wykrywanie-wersji.md#różnice-względem-nmapa)),
- na `-PU` każdy błąd ICMP od samego celu dowodzi, że host żyje; nmap uznaje
  tylko dwa kody,
- na odpowiedź czekamy co najmniej 10 ms dłużej, niż wynosi RTT; nmap na bardzo
  równym łączu nie zostawia żadnego zapasu,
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
cele ─> wykrywanie hostów ─> odwrotny DNS ─> skan portów ─> usługi ─> raport hosta
        ARP / ICMP / TCP     tylko żywe      grupami        -sV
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
  progress.py      Enter, --stats-every: postęp i prognoza     <- timing.cc, nmap_tty.cc
  trace.py         --packet-trace                              <- tcpip.cc, netutil.cc
  scan_connect.py  -sT przez nieblokujące connect()            <- scan_engine_connect.cc
  scan_udp.py      -sU przez zwykłe gniazda                    <- scan_engine_raw.cc
  icmp_budget.py   -sU: kiedy cisza coś znaczy                 (nmap tego nie ma)
  udp_payloads.py  -sU: o co zapytać który port                <- payload.cc
  scan_raw.py      -sS -sA -sW -sF -sN -sX -sM                 <- scan_engine_raw.cc
  service_scan.py  -sV: rozmowa z usługą                       <- service_scan.cc
  service_probes.py  -sV: czytnik bazy pytań i wzorców         <- service_scan.cc
  service-probes   -sV: wbudowana baza
  tcpip.py bpf.py  budowanie i czytanie pakietów, filtr jądra  <- tcpip.cc, libnetutil/
  output.py        ekran, -oN, -oG, -oX, -oJ                   <- output.cc
  scan_socket.py ports.py services.py vendors.py constants.py winsock.py

c_reference/       silnik -sT w C11, do porównania
ci/                porównanie z nmapem, skan kontenerów, diagnostyka systemu
docs/              architektura nmapa, stany portów, wersje usług, C a Python, plan rozwoju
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
wymaga roota oraz pakietów `nmap`, `nftables`, `iproute2` i `openssl`:

```bash
sudo python3 ci/nmap_diff.py
```

Na każdy push CI uruchamia testy na Linuksie (Python 3.10 i 3.13, zwykły
użytkownik i root), Windowsie i macOS, porównanie z nmapem, skan prawdziwych
usług w kontenerach oraz kompilację wersji C z AddressSanitizerem.

---

## Czego tu nie ma

- wykrywania systemu (`-O`) i skryptów NSE,
- skanu SCTP i protokołów IP, idle scanu,
- IPv6 w skanach surowych (`-sT` i `-sU` obsługują oba protokoły),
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
- RFC 9293 (TCP), RFC 768 (UDP), RFC 792 (ICMP), RFC 826 (ARP)
- RFC 6298 — algorytm RTO w TCP (Jacobson/Karels)
- RFC 5681 — slow start i congestion avoidance
