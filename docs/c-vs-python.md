# C a Python: ten sam skaner w dwóch językach

W repozytorium są dwie implementacje silnika `-sT`: `pynmap/` w Pythonie
i `c_reference/connect_scan.c` w C11. Mają te same stałe, tę samą tabelę
`errno` → stan portu, ten sam estymator RTT i te same zasady retransmisji,
więc różnice w kodzie wynikają z języka, a nie z projektu.

| Implementacja | Język | Linie kodu* | Zakres |
|---|---|---|---|
| **nmap** (oryginał) | C++ | ~35 000 w plikach o podobnym zakresie, ~59 000 w głównym katalogu | wszystko |
| **`c_reference/connect_scan.c`** | C11 | 731 | `-sT`, jeden host, IPv4 |
| **`pynmap/`** | Python 3.10+ | 10 336 w 48 modułach, 1 448 w 34 skryptach | [README](../README.md#użycie) |
| z tego silnik `-sT` | | 1 631 | `engine`, `scan_connect`, `scan_socket`, `timing`, `ports`, `constants` |

\* dla C i Pythona bez komentarzy, pustych linii i docstringów; dla nmapa
wszystkie linie.

Wersji w Pythonie nie należy czytać jako „dwa razy dłuższa niż C". Obsługuje
grupy hostów, IPv6, Windows, pingi czasowe, UDP, skany surowe, wykrywanie usług,
trasy i skrypty, a wersja w C żadnej z tych rzeczy.

---

## 1. Wydajność

`127.0.0.1`, wszystkie porty zamknięte, `-T4`, bez wykrywania hostów. Kontener
z Linuksem, Python 3.13.18, gcc 13.3 `-O2`, nmap 7.94, mediana z 15 przebiegów
(z 5 dla 65 535 portów).

| | C | pynmap `-sT` | pynmap `-sS` | nmap `-sT` |
|---|---|---|---|---|
| 1024 porty, sam skan | 5 ms | 20 ms | 26 ms | 20 ms |
| 1024 porty, cały proces | 6 ms | 111 ms | 117 ms | 25 ms |
| 65 535 portów, sam skan | 0,31 s | 2,3 s | 1,7 s | 0,38 s |

Na pętli lokalnej, gdzie odpowiedź przychodzi natychmiast, liczy się tylko
koszt obsługi jednej sondy i Python jest **4–8 razy wolniejszy**. Przy krótkich
skanach dochodzi start: z ok. 80 ms na uruchomienie i importy sam interpreter
zajmuje 12.

W sieci ta różnica znika, bo prawie cały czas to czekanie. Skan 1000 portów
za firewallem trwa 3,7 s i w nmapie, i w pynmap.

| Scenariusz | O czasie decyduje | Czy Python wystarcza |
|---|---|---|
| 1 host, 100 portów | start interpretera | tak |
| `/24`, 1000 portów | timeouty i RTT | tak, czasy jak w nmapie |
| wykrywanie 4096 hostów | w symulacji po równo sieć (22 s) i procesor (19 s) | tak, to już granica |
| dziesiątki tysięcy pakietów na sekundę | koszt jednego pakietu | **nie**, to zadanie dla nmapa albo `masscan` |

Złożoność algorytmu waży więcej niż język. Pierwsza wersja pętli oglądała
wszystkie hosty przy każdym obrocie i dla 4096 hostów zużywała ponad 110 s
procesora. Ograniczenie zbioru roboczego do 512 hostów i pomijanie tych, które
nic nie mają do zrobienia, dało 19 s w tym samym języku.

---

## 2. Różnice w konstrukcjach języka

### 2.1 Tabela `errno` → stan portu

**C** nie ma literałów map, więc tabela jest kodem, a dwie wartości wracają
przez wskaźniki:

```c
static void classify_errno(int code, port_state_t *state, reason_t *reason)
{
    switch (code) {
    case ECONNREFUSED:
        *state = PORT_CLOSED;    *reason = ER_CONREFUSED;      break;
    case EACCES:
    case EPERM:
        *state = PORT_FILTERED;  *reason = ER_ADMINPROHIBITED; break;
    /* ... */
    default:
        *state = PORT_UNKNOWN;   *reason = ER_UNKNOWN;         break;
    }
}
```

W **Pythonie** tabela jest danymi:

```python
_ERRNO_MAP: dict[int, tuple[PortState, Reason]] = {
    errno.ECONNREFUSED: (PortState.CLOSED, Reason.CONREFUSED),
    errno.EACCES: (PortState.FILTERED, Reason.ADMINPROHIBITED),
    errno.EPERM: (PortState.FILTERED, Reason.ADMINPROHIBITED),
    # ...
}

def classify_connect_errno(code: int) -> tuple[PortState, Reason]:
    return _ERRNO_MAP.get(code, (PortState.UNKNOWN, Reason.UNKNOWN))
```

Dane można sprawdzić testem parametrycznym, wypisać albo rozszerzyć w czasie
działania. Kody Winsock to jedno `_ERRNO_MAP.update({...})`, w C byłby to drugi
`switch` pod `#ifdef _WIN32`.

### 2.2 Pamięć i zasoby

W **C** każda alokacja potrzebuje zwolnienia na każdej ścieżce wyjścia. Żeby
nie powtarzać sprzątania przy każdym błędzie, cały stan skanera ma jedną
funkcję zwalniającą. `free(NULL)` jest legalne, więc można ją zawołać także
wtedy, gdy udała się tylko część alokacji:

```c
if (!scanner_init(&sc)) {
    perror("calloc");
    scanner_free(&sc);
    return 1;
}
```

Czy nic nie wycieka, sprawdza w CI AddressSanitizer.

W **Pythonie** pamięcią zajmuje się interpreter, ale tylko pamięcią. Gniazdo
trzeba zamknąć samemu, bo limit deskryptorów skończy się na długo przed
pamięcią. Dlatego każda sonda, która przestaje być potrzebna, przechodzi przez
odpowiednik destruktora:

```python
def _release(self, probe: Probe) -> None:
    sock, probe.sock = probe.sock, None
    if sock is None:
        return
    if self._pending.pop(sock.fileno(), None) is not None:
        self._selector.unregister(sock)
    sock.close()
```

**Odśmiecanie zarządza pamięcią, nie zasobami systemowymi.**

### 2.3 Czekanie na wiele gniazd

**C** używa `select()`. Zbiór trzeba budować od nowa przed każdym wywołaniem
i pamiętać o najwyższym deskryptorze. `FD_SET()` na deskryptorze większym niż
`FD_SETSIZE` (1024) to nie błąd, tylko zapis poza tablicą:

```c
FD_ZERO(&wfds);
for (int i = 0; i < sc->probe_capacity; i++) {
    if (sc->probes[i].fd < 0)
        continue;
    FD_SET(sc->probes[i].fd, &wfds);
    if (sc->probes[i].fd > maxfd)
        maxfd = sc->probes[i].fd;
}
select(maxfd + 1, NULL, &wfds, NULL, &tv);
```

**Python** ma `selectors`, który sam wybiera epoll, kqueue albo select
i pamięta rejestracje między wywołaniami:

```python
self._selector.register(sock, selectors.EVENT_WRITE)
events = self._selector.select(timeout)
```

To jedno z miejsc, w których wersja w Pythonie jest nie tylko krótsza, ale
i lepsza. Wyjątkiem jest Windows, gdzie `selectors` spada do `select()`
z limitem 512 gniazd (`max_sockets_allowed()`).

### 2.4 Budowanie pakietów

W **C** rzutuje się wskaźnik na strukturę i pilnuje kolejności bajtów przy
każdym polu:

```c
struct tcp_hdr *tcp = (struct tcp_hdr *)(packet + ip_len);
tcp->th_sport = htons(sport);
```

W **Pythonie** format opisuje się raz, a `!` ustawia sieciową kolejność bajtów
dla wszystkich pól:

```python
header = struct.pack(
    "!HHIIBBHHH",
    sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
    offset_reserved, int(flags), window, 0, urgent,
)
```

Znika cała klasa błędów (`htons` zapomniane przy jednym polu), kosztem kopii
bufora przy każdym pakiecie.

### 2.5 Suma kontrolna

Ten sam algorytm (RFC 1071). **C** przesuwa wskaźnik:

```c
while (len > 1) { sum += *w++; len -= 2; }
if (len == 1) sum += *(const uint8_t *)w;
while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
return (uint16_t)(~sum);
```

**Python** iteruje po polach:

```python
for (word,) in struct.iter_unpack("!H", data):
    total += word
while total >> 16:
    total = (total & 0xFFFF) + (total >> 16)
return (~total) & 0xFFFF
```

| Dane | Python | C (`-O2`) | |
|---|---|---|---|
| 44 B (SYN z MSS) | 1,0 µs | 0,008 µs | 116× |
| 1500 B | 26 µs | 0,19 µs | 136× |
| 1 MB | 19 ms | 0,14 ms | 137× |

To najgorszy przypadek dla Pythona: ciasna pętla po liczbach. W skanie waży
niewiele, ok. 2 z 25 µs, które zajmuje obsługa całej sondy `-sS`.

`& 0xFFFF` na końcu jest konieczne: liczby w Pythonie nie mają szerokości,
więc `~total` daje liczbę ujemną. W C pilnuje tego typ.

### 2.6 Przesunięcia na liczbach ujemnych

nmap dzieli w estymatorze RTT przez przesunięcie bitowe:

```c
to->srtt += rttdelta >> 3;
```

W Pythonie jest to przepisane dosłownie, a nie jako `int(rttdelta / 8)`:

```python
self.srtt += rttdelta >> 3
```

`rttdelta` bywa ujemna. `>>` zaokrągla wtedy w dół i w gcc, i w Pythonie,
a `int()` w stronę zera, więc estymata rozjechałaby się z oryginałem. Pilnuje
tego `test_subsequent_sample_formula`.

### 2.7 Obsługa błędów

W **C** wynik każdego wywołania trzeba sprawdzić samemu, a kompilator nie
przypomni:

```c
if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    perror("fcntl");
    close(fd);          /* nie zapomnij! */
    return false;
}
```

W **Pythonie** błędu nie da się przeoczyć, za to łatwo pozwolić mu przerwać
za dużo. W skanerze pytanie brzmi zawsze: *kogo dotyczy ten błąd?*

```python
try:
    sock = socket.socket(host.target.family, socket.SOCK_STREAM)
except OSError as exc:
    return self._no_socket(host, exc)
```

Brak deskryptorów znaczy „spróbuj za chwilę", brak IPv6 w jądrze „pomiń tego
hosta", a żaden z nich nie jest powodem, żeby stracić wyniki pozostałych.

### 2.8 Struktury danych

| Do czego | C | Python |
|---|---|---|
| kolejka portów | tablica i indeks | `deque` |
| sondy w locie | tablica struktur, `fd == -1` to wolne miejsce | `OrderedDict` |
| czekające na ponowienie | własny bufor cykliczny | `OrderedDict` |
| wyniki | tablica i druga: numer portu → indeks | `dict[int, PortResult]` |

Wynik jednego portu to 24 bajty w C i ok. 200 w Pythonie. Za to C zawsze
przydziela 256 KB na indeks portów, nawet gdy skanuje ich dziesięć.

| Same wyniki | C | Python |
|---|---|---|
| 10 portów | 256 KB | 2 KB |
| 65 535 portów | 1,8 MB | 13 MB |

Przy 64 hostach skanowanych naraz ta ostatnia liczba robi się poważna, więc
`session.py` ogranicza grupę do miliona wyników w pamięci.

### 2.9 Pułapka: wypisywanie wyników

Pierwsza wersja raportu w C dla każdego z 65 535 numerów portów przeglądała
całą tablicę wyników. Przy 1024 portach to 67 milionów obrotów i raport trwał
dłużej niż sam skan (34 ms zamiast 12). Naprawą był `qsort()` i jedna pętla.

W Pythonie trudniej popełnić ten błąd, bo `sorted(self.results)` jest krótsze
od podwójnej pętli. Biblioteka standardowa podsuwa rozwiązania o dobrej
złożoności, a w C trzeba o nich pamiętać.

### 2.10 Skrypty: wbudowany język czy ten sam

C++ nie wczyta w trakcie działania kawałka C++, więc nmap wbudowuje interpreter
Lua i tłumaczy między dwoma światami: 7500 wierszy w plikach `nse_*.cc` (gniazda,
TLS, certyfikaty, stan skanu) i 1500 wierszy w `nse_main.lua`. W Pythonie
interpreter już jest:

```python
spec = importlib.util.spec_from_loader(name, SourceFileLoader(name, str(path)))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)               # module.action to zwykła funkcja
```

Cały silnik (`script_engine.py`) ma 356 wierszy, razem z wybieraniem po
kategoriach i wyrażeniach. Oba rozwiązania łączy jedno: skrypt może wszystko, co
program. Lua dałoby się zamknąć w piaskownicy, ale nmap tego nie robi, a w Pythonie
się nie da.

W obu językach skrypty czekają na sieć po kilkadziesiąt naraz w jednym wątku: tam
to korutyny Lua, tu `asyncio`.

---

## 3. Ten sam błąd w obu językach

`socket()` może zawieść, bo skończyły się deskryptory. Port wraca wtedy do
kolejki i czeka, aż któraś sonda zwolni swój. Jeśli jednak żadna nie jest
w locie, nie ma kto go zwolnić i pętla kręci się bez końca. Przy `socket()`,
który zawodzi zawsze:

| | przed poprawką | po poprawce |
|---|---|---|
| C | wisi, nic nie wypisuje | `brak wolnych deskryptorów (...)`, koniec |
| Python | wisi, 100% procesora | `Skipping 127.0.0.1 (brak wolnych deskryptorów: ...)`, koniec |

Przy zwykłym `ulimit -n 10` wieszał się tylko Python, bo wersja w C trzymała
mniej gniazd naraz. Łatwo było uznać, że „w C działa". **Objaw** zależał od
implementacji, a **błąd** siedział w algorytmie, więc w obu językach naprawia
go to samo: licznik kolejnych porażek przy pustym zbiorze sond.

---

## 4. Czego tu nie ma względem nmapa

| Funkcja | Dlaczego |
|---|---|
| SCTP, protokoły IP, idle scan, FTP bounce | niezrobione; jest 9 z 14 typów skanu portów |
| skany surowe i `-O` na macOS | trzeba czytać `/dev/bpf` |
| IPv6 w skanach surowych i `-O` | inny nagłówek i suma kontrolna, a w `-O` także inna metoda |
| fragmentacja, wabiki, fałszywy MAC | poza zakresem |

Zrobione bez zewnętrznych bibliotek, choć w nmapie stoi za tym libpcap
i libdnet: filtr BPF w jądrze (`SO_ATTACH_FILTER`, 38 linii w `bpf.py`) oraz
ramki ARP przez `AF_PACKET`. Na Windowsie bez sterownika się nie da, więc tam
i pynmap korzysta z libpcapa: `wpcap.dll` od Npcapa, wołanej przez `ctypes`
(`npcap.py`). Plan dalszych prac: [`rozszerzenia.md`](rozszerzenia.md).

---

## 5. Kiedy który język

**Python** wystarcza wszędzie tam, gdzie program głównie czeka na sieć, czyli
także w skanerze portów dla sieci domowej czy firmowej. Daje krótszy kod
i testy, które symulują sieć w kilku linijkach.

**C** wygrywa, gdy liczy się koszt pojedynczego pakietu albo dostęp do
systemu bez pośredników, i dlatego nmap jest napisany w C++.

Do nauki dobra jest ta kolejność: algorytm w `engine.py`, bo nie zasłaniają go
szczegóły pamięci, potem `connect_scan.c`, żeby zobaczyć, co dokłada język,
a na końcu `scan_engine.cc` nmapa, żeby zobaczyć, co dokłada prawie trzydzieści
lat prawdziwych sieci.
