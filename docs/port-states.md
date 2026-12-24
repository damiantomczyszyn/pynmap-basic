# Tablice decyzyjne: jak powstaje stan portu

Jedyne źródło prawdy dla obu skanerów. Tabele są przepisane z
`handleConnectResult()` (`scan_engine_connect.cc`) i z interpretacji
odpowiedzi w `scan_engine_raw.cc`.

---

## 1. Connect scan (`-sT`)

Źródłem informacji jest `errno` z `connect()` albo z
`getsockopt(SO_ERROR)` po tym, jak deskryptor stał się gotowy do zapisu.

| `errno` | Stan | Powód (`--reason`) | Komentarz |
|---|---|---|---|
| `0` | **open** | `syn-ack` | `connect()` się udał |
| `EISCONN` | **open** | `syn-ack` | połączenie już zestawione |
| `ECONNRESET`, `EPIPE` | **open** | `syn-ack` | połączenie powstało i zostało zerwane (patrz niżej) |
| `ECONNREFUSED` | **closed** | `conn-refused` | przyszedł `RST` |
| `EACCES` | filtered | `admin-prohibited` | lokalny firewall zablokował wyjście |
| `EPERM` | filtered | `admin-prohibited` | jak wyżej |
| `ENOPROTOOPT` | filtered | `proto-unreach` | ICMP protocol unreachable |
| `EHOSTUNREACH` | filtered | `host-unreach` | ICMP host unreachable |
| `ENETUNREACH` | filtered | `net-unreach` | ICMP network unreachable |
| `ENONET` | filtered | `dest-unreach` | brak na macOS/BSD |
| `ETIMEDOUT` | filtered | `no-response` | jądro poddało się samo |
| `EHOSTDOWN` | filtered | `no-response` | host nie odpowiada |
| brak odpowiedzi | filtered | `no-response` | po wszystkich próbach (patrz sekcja 2) |
| cokolwiek innego | — | — | nie mówi nic o porcie, więc port jest ponawiany |

**`ECONNRESET` to port otwarty.** Na `RST` w odpowiedzi na sam `SYN` jądro
zgłasza zawsze `ECONNREFUSED`. `ECONNRESET` dostaje tylko połączenie, które już
powstało, czyli ktoś odesłał `SYN/ACK`, a zaraz potem `RST` (TCP wrappers,
proxy bez backendu). To jedyne miejsce, w którym tabela świadomie odchodzi od
nmapa: ten pisze wtedy „Strange read error" i ponawia próbę. `-sS` pokazuje
taki port jako otwarty w obu programach.

**`EAGAIN` nie oznacza żadnego stanu.** Wcześniejsza wersja tej tabeli podawała
`EAGAIN → open` i powoływała się na nmapa. W źródle (7.94) nmap wypisuje wtedy
tylko, że host żyje, a stanu portu nie ustawia.

**`SO_ERROR == 0` to jeszcze nie połączenie.** Znaczy tylko „nie ma błędu do
odebrania". Połączenie potwierdza `getpeername()`, a gdy to zawiedzie, trzeba
odczytać `SO_ERROR` drugi raz: `RST` potrafi wejść między te dwa wywołania
(na Linuksie 1 raz na 300 połączeń z portem, który od razu je zrywa).

**Gniazdo może połączyć się samo ze sobą.** Przy skanowaniu własnej maszyny
jądro czasem wybiera na port źródłowy dokładnie ten port, który badamy. Dwa
`SYN`-y mijają się w locie i `connect()` się udaje, choć nikt nie nasłuchuje.
Rozpoznajemy to po równych adresach obu końców i ponawiamy sondę z innego
portu. Przed poprawką 4 z 6 przebiegów `-sT -p- 127.0.0.1` pokazywały otwarte
porty, których nie było.

**Czego `-sT` nie potrafi**: rozróżnić `filtered` od `open|filtered`.
Stos TCP jądra zwraca jedną wartość `errno` i nie mamy dostępu do
surowego pakietu, więc tracimy informację o tym, *jak* połączenie
się nie udało.

**Ślad w logach**: `-sT` kończy pełny trzystopniowy handshake, więc
aplikacja po drugiej stronie zobaczy nawiązane i zamknięte połączenie.
To jest widoczne w logach serwera, w przeciwieństwie do `-sS`.

---

## 2. SYN scan (`-sS`)

Źródłem informacji jest surowy pakiet odebrany w odpowiedzi na nasz `SYN`.

### Odpowiedzi TCP

| Flagi w odpowiedzi | Stan | Powód | Komentarz |
|---|---|---|---|
| `SYN` + `ACK` | **open** | `syn-ack` | port słucha |
| `RST` | **closed** | `reset` | nic nie słucha |
| `SYN` bez `ACK` | **open** | `split-handshake-syn` | split handshake, rzadkie |
| inne | *ignorowane* | — | nie nasza odpowiedź |

Dodatkowa walidacja przed przyjęciem odpowiedzi — pakiet jest nasz tylko
wtedy, gdy spełnia **wszystkie** warunki:

1. `ip.src` == adres skanowanego hosta
2. `tcp.dport` == nasz port źródłowy
3. `tcp.sport` == port, który sondowaliśmy
4. dla `SYN/ACK`: `tcp.ack` == nasz `ISN + 1`

Punkt 4 jest istotny dla poprawności: surowy socket odbiera **cały** ruch
TCP wchodzący na maszynę, więc bez tego sprawdzenia cudze połączenie
mogłoby zostać policzone jako odpowiedź na naszą sondę. Dla `RST` go nie
wymagamy: proste stosy TCP (urządzenia wbudowane) potwierdzają w nim sam
`ISN` albo zero, a port źródłowy jest losowy i osobny dla każdej próby.

Numer próby jest zakodowany w porcie źródłowym, jak w nmapie, więc wiadomo,
**na którą** próbę przyszła odpowiedź. Od tego zależy zmierzone RTT
i rozpoznanie, czy pakiet naprawdę zginął.

### Odpowiedzi ICMP

| Typ | Kod | Stan | Powód |
|---|---|---|---|
| 3 | 0 — network unreachable | filtered | `net-unreach` |
| 3 | 1 — host unreachable | filtered | `host-unreach` |
| 3 | 2 — protocol unreachable | filtered | `proto-unreach` |
| 3 | 3 — port unreachable | filtered | `port-unreach` |
| 3 | 9 — network admin prohibited | filtered | `net-prohibited` |
| 3 | 10 — host admin prohibited | filtered | `host-prohibited` |
| 3 | 13 — communication admin prohibited | filtered | `admin-prohibited` |
| 3 | inne kody | *ignorowane* | — |
| 11 | time exceeded | filtered | `time-exceeded` |
| inne typy | — | *ignorowane* | — |

Dopasowanie odpowiedzi ICMP do sondy odbywa się przez **cytat**: pakiet
ICMP unreachable zawiera nagłówek IP oryginalnego pakietu plus jego
pierwsze 8 bajtów danych. Z tych 8 bajtów odzyskujemy `sport`, `dport`
i numer sekwencyjny (`parse_icmp_quote()` w `tcpip.py`).

### Brak odpowiedzi

Cichy port dostaje **filtered** / `no-response`, ale zwykle już po **dwóch**
próbach, a nie po `--max-retries`. Ta opcja jest sufitem: kolejne próby
przysługują dopiero wtedy, gdy jakiś inny port tego hosta odpowiedział na
ponowienie, czyli gdy wiadomo, że pakiety tu giną. Tak samo działa nmap
(`allowedTryno()`).

Odpowiedź spóźniona też się liczy. `-sS` dopasowuje ją do sondy jeszcze długo
po timeoucie (10 × timeout, najwyżej 10 s). `-sT` nie może, bo po timeoucie
gniazdo jest już zamknięte.

### Błąd `sendto()`, czyli zanim pakiet w ogóle wyjdzie

Tej tabeli długo tu brakowało — i ten brak miał konsekwencje. `-sT` od
początku mapował `EPERM`/`EACCES` na **filtered** / `admin-prohibited`
(tabela w sekcji 1), a `-sS` na ten sam błąd **przewracał cały skan**
gołym `raise`, razem z pozostałymi portami, wszystkimi innymi celami
i wynikami już zmierzonymi. Czyli dwa silniki łamały ten sam kontrakt
w dwie różne strony, a nic tego nie pilnowało.

Kluczowe jest rozróżnienie **zasięgu** błędu — czy dotyczy jednego portu,
jednego hosta, czy całego przebiegu:

| `errno` | Zasięg | Stan | Powód | Skąd się bierze |
|---|---|---|---|---|
| `EPERM` | **port** | filtered | `admin-prohibited` | netfilter odrzucił lokalnie generowany pakiet (`OUTPUT -j DROP/REJECT`) |
| `EACCES` | **port** | filtered | `admin-prohibited` | np. broadcast bez `SO_BROADCAST` |
| `EHOSTUNREACH` | port | filtered | `host-unreach` | brak trasy do hosta |
| `ENETUNREACH` | port | filtered | `net-unreach` | brak trasy do sieci |
| `EHOSTDOWN` | host | filtered | `no-response` | sąsiad nie odpowiada |
| `ENETDOWN` | host | filtered | `net-unreach` | interfejs/trasa położone |
| `ENOBUFS`, `EAGAIN` | chwila | — | — | pełny bufor nadawczy: port **wraca do kolejki** |
| pozostałe | host | — | — | pomijamy **hosta** (`_skip_host`), jak `-sT` |

Dwie uwagi z pomiarów, bo oba te punkty łatwo wziąć na odwrót:

* **`EPERM` z reguły firewalla ma zasięg tak wąski, jak sama reguła.**
  `iptables -A OUTPUT -p tcp -d 127.0.0.1 --dport 81 -j DROP` daje `EPERM`
  wyłącznie dla portu 81; port 80 wychodzi normalnie. Reguła bez `--dport`
  obejmuje każdy port tego hosta. Nigdy nie jest to powód, by przerwać
  cały skan.
* **`EINVAL` to jedyny przypadek, w którym głośna śmierć jest właściwa** —
  oznacza, że *my* zbudowaliśmy niepoprawny nagłówek przy `IP_HDRINCL`,
  więc błąd powtórzy się identycznie dla każdej sondy. `EAFNOSUPPORT` nie
  jest tu osiągalny: to błąd `socket()`, nie `sendto()`, więc występuje
  w `-sT` (przy tworzeniu gniazda), a nie w `-sS`.

---

## 3. Dlaczego „filtered" to nie „zamknięte"

Rozróżnienie, które jest sedno interpretacji wyników skanu:

| Stan | Co wiemy | Co to znaczy w praktyce |
|---|---|---|
| **open** | przyszła pozytywna odpowiedź | usługa nasłuchuje |
| **closed** | przyszedł `RST` | host żyje, ale nic nie słucha na tym porcie |
| **filtered** | nie przyszło nic albo ICMP unreachable | **coś** blokuje ruch — firewall, ACL, routing |

`closed` to **informacja pozytywna**: host odpowiedział. Jeśli skan daje
1000 portów `closed` i 24 `filtered`, to te 24 są ciekawsze — ktoś je
celowo zablokował, co samo w sobie jest informacją o architekturze sieci.

Jeśli **wszystkie** porty wychodzą `filtered`, najpewniej:
- host jest za firewallem, który odrzuca ruch bez odpowiedzi (`DROP`, nie `REJECT`),
- host nie istnieje (przy `-Pn` nikt tego nie sprawdza),
- blokuje nas coś po naszej stronie (firewall lokalny, VPN, proxy).

W środowisku z proxy wyjściowym (np. kontener z egress proxy) ruch TCP
do dowolnego adresu bywa odrzucany natychmiast z `ECONNREFUSED` — wtedy
skan pokaże `closed` dla hostów, które wcale nie odpowiedziały. Warto
o tym pamiętać przy interpretacji wyników z takiego środowiska.

---

## 4. Stany, których `pynmap-basic` nie używa

nmap ma jeszcze trzy, dostępne tylko w trybach poza zakresem tego projektu:

| Stan | Skąd się bierze |
|---|---|
| `unfiltered` | tylko `-sA` (ACK scan) — wiemy, że firewall nie blokuje, ale nie wiemy, czy port jest otwarty |
| `open\|filtered` | `-sU`, `-sF`, `-sN`, `-sX` — brak odpowiedzi może znaczyć jedno albo drugie |
| `closed\|filtered` | tylko `-sI` (idle scan) |

Są zadeklarowane w `pynmap/constants.py` (`PortState`), żeby enum
odpowiadał oryginałowi, ale żaden z obecnych skanerów ich nie zwraca.
