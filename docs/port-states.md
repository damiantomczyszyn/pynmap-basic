# Skąd się bierze stan portu

Program nie widzi portu, widzi tylko odpowiedź albo jej brak. Tu jest zapisane,
jaki stan z czego wynika i dlaczego. Kod: `scan_connect.py`, `scan_raw.py`,
`scan_udp.py`, `discovery.py`. Zgodność z nmapem sprawdza w CI `ci/nmap_diff.py`.

## 1. Co znaczą stany

| Stan | Co się stało | Co to znaczy w praktyce |
|---|---|---|
| **open** | ktoś przyjął połączenie albo odpisał | usługa nasłuchuje |
| **closed** | przyszedł `RST` albo odmowa ICMP (UDP) | host żyje, ale nic tu nie nasłuchuje |
| **filtered** | nie przyszło nic albo ICMP unreachable | coś blokuje ruch: firewall, ACL, routing |
| **unfiltered** | przyszedł `RST` na sam `ACK` | firewall przepuszcza, ale nie wiadomo, czy ktoś nasłuchuje |
| **open\|filtered** | cisza tam, gdzie otwarty port też milczy | jedno z dwojga, nie da się rozróżnić |
| **closed\|filtered** | cisza w `-sU --defeat-icmp-ratelimit` | nie czekaliśmy, aż cel zdąży odmówić |

**`filtered` to nie `closed`.** `closed` jest informacją pozytywną: host
odpowiedział. Jeśli skan daje 1000 portów `closed` i 24 `filtered`, ciekawsze
są te 24, bo ktoś je celowo zablokował.

**Same `filtered`** znaczą najczęściej, że:

- firewall celu odrzuca ruch bez odpowiedzi (`DROP`, a nie `REJECT`),
- hosta nie ma, a użyto `-Pn`, więc nikt tego nie sprawdził,
- blokuje coś po naszej stronie: lokalny firewall, VPN, proxy.

### Zobacz to sam

`--packet-trace` pokazuje każdy pakiet. Trzy porty i trzy różne historie: 22 jest
otwarty, 81 ktoś odrzuca regułą `REJECT`, a 100 regułą `DROP`:

```
$ sudo python3 -m pynmap -sS -Pn -n -r -p 22,81,100 --packet-trace 198.18.99.2
SENT (0.0007s) TCP 198.18.99.1:50709 > 198.18.99.2:22 S ttl=64 id=9270 iplen=44  seq=710881630 win=1024 <mss 1460>
SENT (0.0010s) TCP 198.18.99.1:50709 > 198.18.99.2:81 S ttl=64 id=1254 iplen=44  seq=3123755179 win=1024 <mss 1460>
SENT (0.0011s) TCP 198.18.99.1:50709 > 198.18.99.2:100 S ttl=64 id=30747 iplen=44  seq=1885043513 win=1024 <mss 1460>
RCVD (0.0012s) TCP 198.18.99.2:22 > 198.18.99.1:50709 SA ttl=64 id=0 iplen=44  seq=1339606809 win=64240 <mss 1460>
RCVD (0.0013s) ICMP [198.18.99.2 > 198.18.99.1 Communication administratively prohibited by filtering (type=3/code=13) ] IP [ttl=64 id=49883 iplen=72 ]
SENT (1.1031s) TCP 198.18.99.1:50710 > 198.18.99.2:100 S ttl=64 id=4415 iplen=44  seq=2412132141 win=1024 <mss 1460>
```

`S` to SYN, `SA` to SYN/ACK, czyli „tu ktoś słucha". Na port 100 idzie drugie
pytanie, z nowego portu źródłowego, bo pierwsze mogło po prostu zginąć. Po drugiej
ciszy port zostaje `filtered`.

Bez uprawnień (`-sT`, `-sU`) pakietów nie widać, tylko próby połączeń i ich wyniki.

---

## 2. Connect scan (`-sT`)

Wynik to `errno` z `connect()` albo z `getsockopt(SO_ERROR)`, gdy gniazdo
stanie się gotowe do zapisu.

| `errno` | Stan | Powód (`--reason`) | Skąd się bierze |
|---|---|---|---|
| `0`, `EISCONN` | **open** | `syn-ack` | połączenie powstało |
| `ECONNRESET`, `EPIPE` | **open** | `syn-ack` | połączenie powstało i zostało zerwane |
| `ECONNREFUSED` | **closed** | `conn-refused` | przyszedł `RST` |
| `EACCES`, `EPERM` | filtered | `admin-prohibited` | lokalny firewall zablokował wyjście |
| `ENOPROTOOPT` | filtered | `proto-unreach` | ICMP protocol unreachable |
| `EHOSTUNREACH` | filtered | `host-unreach` | ICMP host unreachable albo brak odpowiedzi ARP |
| `ENETUNREACH` | filtered | `net-unreach` | ICMP network unreachable |
| `ENONET` | filtered | `dest-unreach` | tylko Linux |
| `ETIMEDOUT`, `EHOSTDOWN` | filtered | `no-response` | jądro samo się poddało |
| brak odpowiedzi | filtered | `no-response` | po wszystkich próbach (sekcja 6) |
| cokolwiek innego | — | — | nie mówi nic o porcie, więc sonda jest ponawiana |

Windows zgłasza te same sytuacje kodami Winsock (`WSAECONNREFUSED` = 10061
i tak dalej). Mapuje je ta sama tabela.

**`ECONNRESET` to port otwarty.** Na `RST` w odpowiedzi na `SYN` jądro zgłasza
zawsze `ECONNREFUSED`. `ECONNRESET` dostaje tylko połączenie, które już
powstało, czyli ktoś odesłał `SYN/ACK`, a zaraz potem `RST` (TCP wrappers,
proxy bez backendu). Tu świadomie odchodzimy od nmapa: ten pisze „Strange read
error" i ponawia próbę. Przy `-sS` taki port jest otwarty w obu programach.

**`SO_ERROR == 0` to jeszcze nie połączenie.** Znaczy tylko „nie ma błędu do
odebrania". Połączenie potwierdza `getpeername()`, a gdy to zawiedzie, trzeba
odczytać `SO_ERROR` drugi raz, bo `RST` potrafi wejść między te dwa wywołania
(na Linuksie 1 raz na 300 połączeń z portem, który od razu je zrywa).

**Gniazdo może połączyć się samo ze sobą.** Przy skanowaniu własnej maszyny
jądro czasem wybiera na port źródłowy dokładnie ten port, który badamy. Dwa
`SYN`-y mijają się w locie i `connect()` się udaje, choć nikt nie nasłuchuje.
Rozpoznajemy to po równych adresach obu końców i pytamy jeszcze raz.

**Windows ponawia `SYN` także po odmowie**, więc o zamkniętym porcie mówi
dopiero po dwóch sekundach. Skaner tyle nie czeka i każdy zamknięty port
wychodziłby jako `filtered`. Dlatego na Windowsie wyłączamy ponowienia dla
każdego gniazda (`winsock.py`).

**`-sT` widać w logach.** Kończy pełne nawiązanie połączenia, więc aplikacja po
drugiej stronie zobaczy je i jego zerwanie.

---

## 3. Skany surowymi pakietami

Różnią się tym, jakie flagi wysyłają, i co wtedy znaczą `RST` i cisza.

| Skan | Wysyłamy | `RST` | Cisza | Do czego |
|---|---|---|---|---|
| `-sS` | `SYN` | closed | filtered | podstawowy skan |
| `-sA` | `ACK` | unfiltered | filtered | sprawdzanie reguł firewalla |
| `-sW` | `ACK` | open, gdy okno ≠ 0, inaczej closed | filtered | działa tylko na niektórych systemach |
| `-sF` | `FIN` | closed | open\|filtered | prosty filtr patrzący na `SYN` |
| `-sN` | nic | closed | open\|filtered | jak `-sF` |
| `-sX` | `FIN+PSH+URG` | closed | open\|filtered | jak `-sF` |
| `-sM` | `FIN+ACK` | closed | open\|filtered | jak `-sF`, dawne systemy BSD |

`-sF`, `-sN` i `-sX` opierają się na RFC 9293: zamknięty port odpowiada `RST`
na każdy segment bez `RST`, a otwarty ma milczeć, jeśli nie ma w nim `SYN`,
`ACK` ani `RST`. Windows tej zasady nie przestrzega i odsyła `RST` zawsze, więc
wszystkie porty wychodzą tam jako `closed`.

`--scanflags` zmienia tylko wysyłane flagi. Odpowiedzi czyta się tak, jak
w wybranym typie skanu.

### Odpowiedzi TCP

`SYN/ACK` znaczy **open** (`syn-ack`), ale tylko w `-sS`. Sam `SYN` też, jako
rzadki „split handshake" (`split-handshake-syn`).

Surowe gniazdo i Npcap widzą cały ruch TCP maszyny. Pakiet uznajemy za odpowiedź,
gdy zgadzają się wszystkie warunki:

1. adres źródłowy to skanowany host,
2. port źródłowy to badany port, a docelowy to port, z którego wysłaliśmy sondę,
3. `SYN/ACK` potwierdza nasz numer sekwencyjny.

Od `RST` punktu 3 nie wymagamy, bo proste stosy TCP w urządzeniach
wbudowanych wpisują tam byle co. Port źródłowy jest losowy, inny dla każdej
próby, i to wystarcza. Z niego też wiadomo, **na którą** próbę przyszła
odpowiedź, a od tego zależy zmierzone RTT.

### Odpowiedzi ICMP

| Typ, kod | Powód | |
|---|---|---|
| 3, 0 | `net-unreach` | |
| 3, 1 | `host-unreach` | |
| 3, 2 | `proto-unreach` | |
| 3, 3 | `port-unreach` | domyślny `REJECT` w iptables |
| 3, 9 | `net-prohibited` | |
| 3, 10 | `host-prohibited` | |
| 3, 13 | `admin-prohibited` | |
| 11 | `time-exceeded` | |

Każda znaczy **filtered**. Pozostałe kody ignorujemy, bo nie dotyczą portu.
Sondę rozpoznajemy po cytacie: błąd ICMP zawiera początek pakietu, który go
wywołał, a w nim nasze porty i numer sekwencyjny.

### Gdy pakiet w ogóle nie wyszedł

Błąd wysyłania to nie odpowiedź z sieci, więc liczy się, kogo dotyczy.

| `errno` | Wynik | Skąd się bierze |
|---|---|---|
| `EPERM`, `EACCES` | port filtered, `admin-prohibited` | lokalny firewall, dokładnie w zakresie swojej reguły |
| `EHOSTUNREACH` | port filtered, `host-unreach` | z Npcapem: nikt nie odpowiedział na ARP |
| `ENETUNREACH`, `ENETDOWN` | port filtered, `net-unreach` | karta sieciowa zniknęła |
| `EHOSTDOWN` | port filtered, `no-response` | |
| `ENOBUFS`, `EAGAIN` | port wraca do kolejki | chwilowo pełny bufor nadawczy |
| pozostałe | pomijamy hosta i podajemy powód | |

Host bez trasy (także trasa `blackhole` albo `prohibit`) jest pomijany, zanim
cokolwiek wyślemy. Żaden z tych błędów nie przerywa skanu pozostałych celów.

---

## 4. Skan UDP (`-sU`)

| Odpowiedź | Stan | Powód |
|---|---|---|
| datagram, choćby pusty | **open** | `udp-response` |
| ICMP port unreachable od **samego celu** | **closed** | `port-unreach` |
| ICMP port unreachable od kogoś innego | filtered | `port-unreach` |
| pozostałe ICMP z tabeli wyżej | filtered | według kodu |
| cisza | open\|filtered | `no-response` |

Pytania idą przez zwykłe gniazdo połączone z badanym portem. Jądro samo
dopasowuje błąd ICMP do gniazda, które go wywołało. Na Linuksie można odczytać
cały błąd z kolejki gniazda (`IP_RECVERR`): typ, kod, nadawcę i TTL. macOS
i Windows, o ile w ogóle coś powiedzą, podają tylko kod błędu:

| Kod | Stan | Skąd się bierze |
|---|---|---|
| `ECONNREFUSED`, na Windowsie `WSAECONNRESET` | closed | ICMP port unreachable |
| `EHOSTUNREACH`, `ENETUNREACH`, `ENOPROTOOPT` | filtered | inne ICMP unreachable |
| `WSAENETRESET` (Windows) | filtered | skończył się TTL |
| `EPERM`, `EACCES` | filtered | lokalny firewall |

**Zapora Windows ukrywa odmowy.** W ustawieniach domyślnych zatrzymuje błędy ICMP
od innych komputerów, zanim gniazdo się o nich dowie, więc zamknięty port milczy.
Zmierzone w CI na Windows Server 2025 w sieci udawanej przez `ci/tunnel_lab.py`:
z zaporą `open|filtered`, po jej wyłączeniu `closed`. Dlatego, gdy jest Npcap,
skaner słucha ICMP wprost na karcie sieciowej i zna wtedy cały błąd, jak na
Linuksie. Bez Npcapa i przez VPN zostaje `open|filtered` i uwaga przy wyniku.

Bez Npcapa odmowy przepuści też reguła zapory, którą dodaje administrator:

```bash
netsh advfirewall firewall add rule name=pynmap "protocol=icmpv4:3,any" dir=in action=allow
```

Z nią zamknięty port wychodzi jako `closed` także przez VPN (zmierzone). Usuwa ją
`netsh advfirewall firewall delete rule name=pynmap`.

**Cisza to nie dowód.** Systemy limitują błędy ICMP (Linux: jeden na sekundę dla
jednego odbiorcy), więc zamknięty port też potrafi milczeć. Skaner pamięta,
kiedy cel zużył prawo do odpowiedzi. Cisza portu zapytanego w tym czasie się nie
liczy i port dostaje to samo pytanie jeszcze raz. Dopiero port, który milczał,
choć cel miał z czego odpowiedzieć, wychodzi jako `open|filtered`. Szczegóły:
nagłówek `icmp_budget.py`.

**Pytanie ma znaczenie.** Usługa zwykle ignoruje datagramy spoza swojego
protokołu. Porty z listy w `udp_payloads.py` dostają właściwe pytanie, reszta
pusty datagram.

---

## 5. Czy host żyje

| Sonda | Kiedy | Host żyje, gdy |
|---|---|---|
| ARP | sieć lokalna, surowe pakiety | odpowie |
| ICMP echo, ICMP timestamp, `SYN` na 443, `ACK` na 80 | poza siecią lokalną, surowe pakiety | odpowie na którąkolwiek, choćby `RST` |
| `connect()` na 80 i 443 | bez surowych pakietów, dla IPv6, a na Windowsie też przez VPN | połączenie się uda **albo** zostanie odrzucone |
| ARP przez system (`SendARP`) | Windows, sieć lokalna, razem z `connect()` | odpowie |
| datagram UDP | tylko na życzenie (`-PU`), do hostów, które zignorowały resztę | odpowie albo odmówi przez ICMP |

Błąd ICMP „unreachable" od **samego celu** też dowodzi, że żyje. Ten sam błąd
od routera nie mówi o nim nic.

W sieci lokalnej ARP działa nawet z `-Pn`, jeśli po nim jest skan surowymi
pakietami. Adres bez odpowiedzi ARP nie istnieje, więc czekanie na jego porty
nie ma sensu. Wyłącza to `--disable-arp-ping`.

**Urządzenie włączone przed chwilą.** Gdy sąsiad raz nie odpowie na ARP, Windows
przez blisko minutę wysyła pakiety do niego przez bramę domyślną, choćby była na innej
karcie, a `SendARP` potrafi w tym czasie tylko czekać, o nic nie pytając (zmierzone na
Windows Server 2025). Skan powtórzony zaraz po włączeniu urządzenia mógłby go więc nie
znaleźć. Dlatego pynmap:

- trasę czyta z tablicy systemu, zamiast pytać `GetBestRoute()` albo `connect()`,
- z Npcapem pyta przez ARP sam, jak nmap,
- zwykłym gniazdom każe wysyłać tą kartą, za którą stoi sąsiad (`IP_UNICAST_IF`); system
  pyta wtedy o niego jeszcze raz, zwykle od razu, a czasem po sekundzie,
- przed każdym `SendARP` wysyła tak do sąsiada pusty datagram UDP na port 9.

Linux nie ma tego problemu: trasy nie zmienia, a o milczącego sąsiada pyta przy
każdej próbie.

**Pierwsze sondy przy `-Pn`.** Dla sąsiada, którego adresu MAC jeszcze nie zna, Windows
trzyma tylko ostatni pakiet: z ośmiu `connect()` wysłanych naraz dochodził jeden
(zmierzone). Po wykrywaniu hostów system ten adres już zna, a przy `-Pn` pynmap
najpierw o niego pyta. Linux przechowuje takich pakietów ponad 200 kB na sąsiada.

W tunelu VPN nie ma ani adresów MAC, ani tych kłopotów, więc pynmap o nic tam nie pyta.
`SendARP` czekałoby na odpowiedź 4 sekundy przy każdym skanie.

---

## 6. Ile razy pytamy

Cichy port dostaje zwykle **dwie** próby. `--max-retries` jest sufitem: dalsze
próby przysługują dopiero wtedy, gdy jakiś inny port tego hosta odpowiedział na
ponowienie, czyli gdy wiadomo, że pakiety tu giną.

Odpowiedź spóźniona też się liczy. Skany surowe i `-sU` przyjmują ją jeszcze
długo po timeoucie (dziesięciokrotność timeoutu, najwyżej 10 s). `-sT` nie
może, bo po timeoucie gniazdo jest już zamknięte.

Gdy na jeden port przyjdą dwie różne odpowiedzi, wygrywa ta, która mówi więcej:
późniejsze `filtered` nie zastąpi `open`.
