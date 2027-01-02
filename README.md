# pynmap-basic

Skaner portów **nmapa napisany od nowa w Pythonie**: te same opcje, te same
algorytmy, bez zależności. Projekt edukacyjny, z drugą implementacją silnika
w C do porównania.

```
$ sudo python3 -m pynmap -A -T4 -n -p 22,1883,6053,8123 10.98.0.2
Starting pynmap-basic 0.8.0 ( https://github.com/damiantomczyszyn/pynmap-basic ) at 2026-12-29 07:53 UTC
pynmap-basic scan report for 10.98.0.2
Host is up (0.00016s latency).
PORT     STATE  SERVICE VERSION
22/tcp   open   ssh     OpenSSH 10.2p1 Ubuntu 2ubuntu3.8 (Ubuntu Linux; protocol 2.0)
| ssh-hostkey: 
|   3072 4c:9b:eb:5d:56:22:2c:a1:ac:d0:be:ba:3e:02:b1:d5 (RSA)
|   256 fe:85:66:9e:0d:41:21:5d:2d:39:5c:76:df:90:c1:2e (ECDSA)
|_  256 00:47:bd:e6:01:34:10:3d:a7:18:63:d0:5a:fa:d2:bf (ED25519)
1883/tcp closed mqtt
6053/tcp open   esphome ESPHome native API 2026.12.2
| esphome-info: 
|   Name: kuchnia
|   Friendly name: Czujnik w kuchni
|   ESPHome version: 2026.12.2
|   Board: host
|   Manufacturer: Host
|   Compiled: 2026-12-25 06:47:58 +0000
|   MAC address: 98:35:69:AB:F6:79
|   Encryption: no
|_  WARNING: Anyone on the network can control this device without a password
8123/tcp open   http    Home Assistant
| home-assistant-info: 
|   Login methods: 
|_    Home Assistant Local
| http-robots.txt: 1 disallowed entry 
|_/
|_http-title: Home Assistant
MAC Address: 82:94:0A:8F:FD:86 (Unknown)
Device type: general purpose
Running: Linux 6.X|7.X
OS CPE: cpe:/o:linux:linux_kernel:6 cpe:/o:linux:linux_kernel:7
OS details: Linux 6.16 - 7.4
Network Distance: 1 hop
Service Info: Host: kuchnia; OS: Linux; Device: ESP32 or ESP8266 device; CPE: cpe:/o:linux:linux_kernel

TRACEROUTE
HOP RTT     ADDRESS
1   0.16 ms 10.98.0.2

pynmap-basic done: 1 IP address (1 host up) scanned in 7.47 seconds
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

Bez uprawnień działają `-sT`, `-sV`, `-sU`, `--traceroute`, skrypty i wykrywanie hostów
przez `connect()`. Skany surowymi pakietami, ARP i `-O` wymagają na Windowsie
[Npcapa](#windows-i-macos), a na Linuksie `CAP_NET_RAW`, czyli `sudo` albo polecenia
poniżej. Bez podanego typu skanu program sam wybiera: `-sS`, jeśli może, a jeśli nie, `-sT`.
Opcja `--unprivileged` każe mu działać tak, jakby uprawnień nie było.

```bash
sudo setcap cap_net_raw+ep "$(readlink -f "$(which python3)")"
```

To nadaje uprawnienie **całemu interpreterowi**, więc każdy skrypt Pythona
będzie mógł otwierać surowe sockety. Na maszynie współdzielonej lepsze jest
`sudo`.

### Windows i macOS

`-sT`, `-sV` i skrypty działają wszędzie tak samo. Reszta zależy od systemu:

| | skany surowe (`-sS`, `-sA`, …) i `-O` | `-sU` | wykrywanie hostów | `--traceroute` |
|---|---|---|---|---|
| Linux | z `CAP_NET_RAW` | działa | ARP, ICMP i TCP; bez uprawnień `connect()` | działa |
| Windows z Npcapem | **działają** | działa | ARP, ICMP i TCP | tylko IPv4 |
| Windows bez Npcapa | odmawiają | nie odróżnia portu zamkniętego od milczącego | ARP w sieci lokalnej, dalej `connect()` | tylko IPv4 |
| macOS | odmawiają | działa | `connect()` | tylko IPv4 |

**Npcap.** Windows nie wypuszcza segmentów TCP z surowych socketów, nawet
administratorowi. nmap omija to sterownikiem [Npcap](https://npcap.com), który
podaje gotowe ramki wprost karcie sieciowej, i pynmap robi to samo. Instalatory
nmapa i Wiresharka mają go w zestawie, więc możesz go już mieć. Czy działa,
powie Ci `python ci/platform_probe.py`. Konsola administratora jest potrzebna
tylko wtedy, gdy przy instalacji zaznaczono „Restrict Npcap driver's access to
Administrators only". Licencja pozwala mieć go bez opłat na pięciu komputerach,
ale nie pozwala rozpowszechniać, dlatego trzeba go zainstalować osobno.

**Npcapa w wersji od 1.81 do 1.86 najpierw zaktualizuj.** Według
[listy zmian](https://github.com/nmap/npcap/blob/master/CHANGELOG.md) sterownika
wersje te potrafią wywołać niebieski ekran, więc pynmap ich nie używa.

**VPN i IPv6.** Npcap wysyła tylko przez Ethernet i Wi-Fi, a surowych skanów
IPv6 pynmap jeszcze nie ma na żadnym systemie. Skan bez podanego typu użyje
wtedy `-sT` i o tym powie, a wpisane wprost `-sS` odmówi.

**macOS.** Tu nie pomoże nawet root: jądro nie przekazuje surowym socketom
odebranych segmentów TCP, więc każdy port wychodziłby jako `filtered`. nmap
czyta je przez `/dev/bpf`, a pynmap jeszcze tego nie umie.

Wykrywanie przez `connect()` pyta porty 80 i 443. Host, który blokuje oba,
wygląda na martwy, tak samo jak w nmapie bez uprawnień. `-Pn` skanuje go mimo
to, a `-PS22,8080` pyta inne porty. Na Windowsie w sieci lokalnej tego problemu
nie ma nawet bez Npcapa, bo o adres MAC pytamy tam przez funkcję systemową `SendARP`.

Na Windowsie `-sT` wyłącza ponawianie SYN przez system. Windows ponawia SYN
także po odmowie, więc `connect()` do zamkniętego portu zgłasza błąd dopiero
po dwóch sekundach (zmierzone: 2005–2030 ms, bez ponowień 0,1–0,2 ms). Skaner
tyle nie czeka i zamknięty port wychodziłby jako `filtered`. Wymaga to Windows
10 1709 lub nowszego; na starszym zamknięte porty mogą wyglądać na filtrowane.

CI sprawdza to na prawdziwym Windowsie i macOS. Jeśli u Ciebie wynik się nie
zgadza, uruchom diagnostykę. Mierzy, co system zgłasza dla `connect()`, UDP i echa
ICMP, czy przez Npcapa słychać router, i skanuje na `localhost` porty, których stan
sama ustawiła. Poza `localhost` pyta tylko router:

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

# to samo bez uprawnień albo na Windowsie bez Npcapa
python3 -m pynmap -sT -p 1-1000 --open -T4 192.168.1.0/24

# jeden host, wszystkie porty
python3 -m pynmap -sT -p- 192.168.1.10

# co działa na otwartych portach: program, wersja, urządzenie
python3 -m pynmap -sT -sV 192.168.1.10

# jaki system ma każde urządzenie w sieci
sudo python3 -m pynmap -sS -O --osscan-guess -F -T4 192.168.1.0/24

# urządzenia w domu: strony WWW, Home Assistant, ESPHome, MQTT, dyski sieciowe
python3 -m pynmap -sT -sC --open -T4 -p 22,80,443,445,1883,6053,8080,8123 192.168.1.0/24

# usługi UDP: DNS, SNMP, mDNS, CoAP, KNX, żarówki i gniazdka Wi-Fi
python3 -m pynmap -sU -F 192.168.1.10

# którędy idą pakiety do serwera
python3 -m pynmap -sT -F --traceroute scanme.nmap.org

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
| System | `-O`, `--osscan-guess`, `--osscan-limit`, `--max-os-tries`, `--osdb`, `--osdb-add` |
| Skrypty | `-sC`, `--script`, `--script-args`, `--script-args-file`, `--script-help`, `--script-timeout`, `--script-trace` |
| Trasa | `--traceroute`; `-A` to razem `-O -sV -sC --traceroute` |
| Tempo | `-T0`…`-T5`, `--min-rate`, `--max-rate`, `--max-retries`, `--host-timeout`, `--scan-delay`, `--max-scan-delay`, `--{initial,min,max}-rtt-timeout`, `--{min,max}-parallelism`, `--{min,max}-hostgroup`, `--defeat-icmp-ratelimit` |
| Pakiety | `-g`, `-S`, `--ttl`, `--unprivileged` |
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

## System operacyjny

`-O` wysyła do hosta 16 nietypowych pakietów i poznaje system po tym, jak na nie
odpowiada:

```
$ sudo python3 -m pynmap -n -O -p 22,81 10.77.0.2
PORT   STATE  SERVICE
22/tcp open   ssh
81/tcp closed hosts2-ns
MAC Address: 46:25:2F:5E:BF:59 (Unknown)
Device type: general purpose
Running: Linux 6.X|7.X
OS CPE: cpe:/o:linux:linux_kernel:6 cpe:/o:linux:linux_kernel:7
OS details: Linux 6.16 - 7.4
Network Distance: 1 hop
```

Wbudowaną bazę zmierzyliśmy od zera. Zna Linuksa od 2.6.24 do 7.4, Windowsa 11,
Windows Server 2022 i 2025, macOS 15 i 26, FreeBSD 14 i 15 oraz lwIP, czyli stos TCP/IP
z ESP32 i ESP8266. Jeśli w systemie jest nmap, program bierze też ok. 6000 jego wpisów.
Gdy nic nie pasuje idealnie, `--osscan-guess` pokazuje najbardziej podobne.

Urządzenie, którego baza nie zna, dopiszesz sam: do pliku wystarczy wkleić odcisk
z ekranu i dodać nazwę.

```bash
sudo python3 -m pynmap -O --osdb-add moje-systemy.txt 192.168.1.50
```

Jak to działa, jak często trafia i jak napisać taki plik:
[`docs/wykrywanie-systemu.md`](docs/wykrywanie-systemu.md).

---

## Skrypty

`-sC` zadaje otwartym portom pytania, których nie zada samo `-sV`: do kiedy ważny
jest certyfikat, czy ktoś założył hasło, co urządzenie ogłasza przez mDNS.
W zestawie są 34 skrypty: 28 o tych samych nazwach i wynikach co w nmapie i sześć dla domu,
które pytają Home Assistanta, Zigbee2MQTT, ESPHome, Tasmotę, Shelly i WLED.

Własny skrypt to plik Pythona z jedną funkcją:

```python
"""Wersja oprogramowania stacji pogodowej."""

from pynmap.scripting import port_or_service

CATEGORIES = ("discovery", "safe")
portrule = port_or_service(5080)


async def action(host, port, net):
    state = (await net.http_get("/api/state")).json()
    return {"Firmware": state["version"]} if state else None
```

```bash
python3 -m pynmap -sT -p 5080 --script stacja-pogody.py 192.168.1.50
```

Lista skryptów, wybieranie i pisanie własnych krok po kroku:
[`docs/skrypty.md`](docs/skrypty.md).

---

## Trasa do hosta

`--traceroute` pokazuje routery po drodze. Nie wymaga uprawnień, także na Windowsie
i macOS (nmap potrzebuje roota albo Npcapa).

```
$ python3 -m pynmap -n -p 80 --traceroute 198.18.83.2 198.18.85.2
pynmap-basic scan report for 198.18.83.2
Host is up (0.00038s latency).
PORT   STATE SERVICE
80/tcp open  http

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
1   0.78 ms 198.18.80.2
2   0.76 ms 198.18.81.2
3   0.73 ms 198.18.82.2
4   0.91 ms 198.18.83.2

pynmap-basic scan report for 198.18.85.2
Host is up (0.00017s latency).
PORT   STATE  SERVICE
80/tcp closed http

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
-   Hops 1-2 are the same as for 198.18.83.2
3   ...
4   1.30 ms 198.18.85.2
```

**Czym pyta.** Pakietem, na który host już raz odpowiedział, tutaj na port 80.
Zapora, która przepuściła skan, przepuści więc i to pytanie, a zwykły `traceroute`
często się na niej zatrzymuje. Windows i macOS pozwalają zwykłym programom tylko na echo
ICMP (jak w `tracert`), dlatego cel, który na nie milczy, program znajduje tam przez
`connect()`.

**`...`** to router, który pakiety przesyła, ale sam się nie odzywa. Bywa też, że
odpowiada najwyżej raz na sekundę, więc drugi skan pokaże więcej.

**Wiele hostów naraz.** O wspólny początek trasy program pyta raz. 64 hosty za tymi
samymi dziesięcioma routerami to ok. 150 pakietów zamiast 700.

**Gdy router odmówi**, trasa się na nim kończy, a pod tabelą jest powód:
`Dalej nie ma drogi: 198.18.82.2 odpowiada admin-prohibited.`

---

## Skan UDP

W TCP za zamknięty i otwarty port odpowiada jądro. W UDP jest inaczej, i stąd
trzy rzeczy, które warto wiedzieć przed pierwszym `-sU`.

**Nie wymaga uprawnień.** nmap wysyła tu surowe pakiety, więc potrzebuje roota
albo Npcapa. Zwykłe gniazdo UDP dostaje od systemu błąd ICMP, który wywołało,
i to wystarcza. Wyjątkiem jest Windows: jego zapora domyślnie zatrzymuje odmowy
od innych komputerów, więc bez [Npcapa](#windows-i-macos) zamknięty port wygląda
tam na `open|filtered` i program o tym przypomina. Porty otwarte widać tak samo.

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
`-sV` o nich mówi. Trzeci rozmawia ze skryptami, a ich wyniki mają się zgadzać co
do znaku. Kolejne leżą za czterema routerami, z których jeden milczy, i tam
porównywane są trasy. Na pytania `-O` odpowiada stado 144 udawanych systemów. Test
sprawdza też ślad pakietów i nasz XML ze schematem nmapa (`nmap.dtd`).

**78 z 78 scenariuszy zgodnych** z nmapem 7.98, a poza trasą IPv6 sprawdzone też
z 7.94. Test chodzi w CI, a skan wyraźnie wolniejszy niż w nmapie też go oblewa.

| Skan (czas w sekundach) | nmap | pynmap |
|---|---|---|
| `-sS -T4 -p 1-1200`, 1000 portów za DROP | 3,7 | 3,7 |
| `-sS -T3`, 100 cichych portów, bez pingu | 21,1 | 21,0 |
| `-sn` na `/24` (ARP) | 1,9 | 1,2 |
| `-sS -p 1-1000 --open -T4` na `/24` | 5,4 | 4,6 |
| `-sU -T4`, 140 portów, cel bez limitu ICMP | 1,4 | 1,8 |
| `-sV -T5`, 218 usług | 16,2 | 17,6 |
| `-O --max-os-tries 1`, 60 hostów | 2,0 | 2,1 |
| `--script`, 19 skryptów na 14 portach | 15,2 | 2,3 |
| `--traceroute` do hosta, który milczy | 9,1 | 3,3 |

Świadome różnice:

- `-sU` nie zgaduje na celach z limitem ICMP (tabela wyżej) i działa bez roota,
- `-sV` pokazuje nierozpoznane odpowiedzi
  ([pełna lista](docs/wykrywanie-wersji.md#różnice-względem-nmapa)),
- `-O` podaje czas pracy tylko wtedy, gdy zegar celu naprawdę go zdradza, i wymienia
  wszystkie powody niepewnego wyniku
  ([pełna lista](docs/wykrywanie-systemu.md#różnice-względem-nmapa)),
- skrypty są w Pythonie, nie w Lua, i mają limit czasu
  ([pełna lista](docs/skrypty.md#różnice-względem-nmapa)),
- `--traceroute` kończy trasę na routerze, który odmówił, i podaje powód; nmap
  powtarza jego adres do trzydziestego skoku,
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
cele ─> wykrywanie hostów ─> DNS ─> skan portów ─> usługi ─> system ─> trasa ─> skrypty ─> raport
        ARP / ICMP / TCP            grupami        -sV       -O                 -sC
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
  wire.py          surowe pakiety: wysyłka i odbiór            <- libdnet, libpcap
  npcap.py         to samo na Windowsie, przez sterownik Npcap <- libdnet, libpcap
  service_scan.py  -sV: rozmowa z usługą                       <- service_scan.cc
  service_probes.py  -sV: czytnik bazy pytań i wzorców         <- service_scan.cc
  service-probes   -sV: wbudowana baza
  os_scan.py       -O: kogo i kiedy pytać                      <- osscan2.cc
  os_probes.py     -O: szesnaście sond                         <- osscan2.cc
  os_fingerprint.py  -O: odcisk z odpowiedzi                   <- osscan2.cc
  os_db.py         -O: czytnik bazy i dopasowanie              <- osscan.cc
  os_report.py     -O: które dopasowania pokazać               <- output.cc
  os-db            -O: wbudowana baza
  traceroute.py    --traceroute: o co i kiedy pytać             <- traceroute.cc
  route_probes.py  --traceroute: jak wysłać jedną sondę         <- traceroute.cc
  script_engine.py -sC: wczytywanie, wybór i uruchamianie      <- nse_main.lua
  scripting.py     -sC: to, z czego korzysta autor skryptu     <- nselib/
  scripts/         -sC: wbudowane skrypty                      <- scripts/
  links.py webclient.py starttls.py                            <- nsock, nselib/http.lua
                   rozmowy TCP, TLS, UDP i HTTP dla -sV i skryptów
  asn1.py certificates.py ciphers.py dnsmessage.py             <- nselib/
  ntlm.py smb.py snmp.py tls_hello.py
                   protokoły dla skryptów
  tcpip.py bpf.py  budowanie i czytanie pakietów, filtr jądra  <- tcpip.cc, libnetutil/
  output.py        ekran, -oN, -oG, -oX, -oJ                   <- output.cc
  scan_socket.py ports.py services.py vendors.py constants.py winsock.py

c_reference/       silnik -sT w C11, do porównania
ci/                porównanie z nmapem, sztuczne sieci, skan kontenerów, diagnostyka
docs/              architektura nmapa, stany portów, usługi, systemy, skrypty, C a Python, plany
tests/             testy (pytest); simnet.py i servers.py to sieci w pamięci z wirtualnym zegarem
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

Testy surowych pakietów są pomijane tam, gdzie nie da się ich wysłać. Porównanie z nmapem
wymaga roota oraz pakietów `nmap`, `nftables`, `iproute2` i `openssl`:

```bash
sudo python3 ci/nmap_diff.py
```

Na każdy push CI uruchamia testy na Linuksie (Python 3.10 i 3.13, zwykły
użytkownik i root), Windowsie (z Npcapem i bez) i macOS, porównanie z nmapem, trasy
przez sztuczne routery na wszystkich trzech systemach, surowe skany w sztucznej sieci
ethernetowej na Linuksie i Windowsie, skan prawdziwych usług w kontenerach oraz
kompilację wersji C z AddressSanitizerem. Każdy z trzech systemów musi też rozpoznać
sam siebie przez `-O`, a Windows i macOS także z włączoną zaporą.

---

## Czego tu nie ma

- skryptów NSE w Lua (są [własne, w Pythonie](docs/skrypty.md)),
- skanu SCTP i protokołów IP, idle scanu,
- IPv6 w skanach surowych i `-O` (`-sT` i `-sU` obsługują oba protokoły, `--traceroute`
  na Linuksie),
- skanów surowych i `-O` na macOS,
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
