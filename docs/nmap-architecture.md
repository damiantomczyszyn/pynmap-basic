# Jak wygląda kod nmapa: od celu do stanu portu

Analiza drzewa źródeł nmapa w wersji **7.993SVN** (commit `68739db`,
2026-11-12, `github.com/nmap/nmap`).

Celem jest zrozumienie, którędy przebiega wykonanie `nmap -sT` i `nmap -sS`,
od rozwinięcia celów po stan portu, bo tę część odtwarza `pynmap-basic`.

---

## 1. Skala projektu

| Zakres | Linie |
|---|---|
| Główny katalog (105 plików `.cc` / `.h`) | ~59 300 |
| Pliki istotne dla skanu portów (13 plików, tabela niżej) | ~17 000 |
| Wbudowane biblioteki (`libpcap`, `libdnet-stripped`, `liblua`, `libssh2`, `libpcre`, `libz`, `liblinear`, `libnetutil`) | dodatkowo dziesiątki tysięcy |

nmap wozi własne, odchudzone kopie bibliotek (`libdnet-stripped`,
`libpcap`), żeby zachować kontrolę nad zachowaniem na wszystkich
platformach. To jedna z przyczyn rozmiaru drzewa.

## 2. Pliki istotne dla skanu portów

| Plik | Linie | Rola | Odpowiednik w `pynmap` |
|---|---|---|---|
| `nmap.cc` | 2 902 | `main()`, parsowanie ~150 opcji, `getpts()`, grupy hostów | `cli.py`, `ports.py`, `session.py` |
| `scan_engine.cc` | 2 844 | `ultra_scan()` — wspólny silnik wszystkich skanów | `engine.py` |
| `scan_engine.h` | 696 | `UltraScanInfo`, `HostScanStats`, `UltraProbe`, `GroupScanStats` | `engine.py` |
| `scan_engine_connect.cc` | 664 | connect scan (`-sT`) | `scan_connect.py` |
| `scan_engine_raw.cc` | 2 201 | skany na surowych pakietach (`-sS`, `-sU`, `-sA`, …) | `scan_raw.py` (siedem skanów TCP), `discovery.py` |
| `timing.cc` | 796 | estymator RTT, okno zatłoczenia, `RateMeter` | `timing.py` |
| `timing.h` | 254 | `timeout_info`, `scan_performance_vars`, `ultra_timing_vals` | `timing.py` |
| `tcpip.cc` | 1 597 | budowanie i odbiór pakietów, pcap | `tcpip.py`, `wire.py`, `bpf.py`, `npcap.py` |
| `portlist.cc` | 967 | przechowywanie stanów portów | `ports.py` |
| `targets.cc` | 622 | strumieniowanie celów, wykrywanie hostów | `targets.py`, `discovery.py` |
| `TargetGroup.cc` | 204 | parsowanie `10.0.0-2.1-5`, CIDR | `targets.py` |
| `Target.cc` | 555 | jeden cel: adresy, MAC, trasa, wyniki | `targets.py` |
| `output.cc` | 2 699 | formaty normal / grepable / XML | `output.py` |

**Obserwacja**: `scan_engine_connect.cc` ma tylko 664 linie, bo cała logika
tempa, retransmisji i kolejkowania siedzi we wspólnym `scan_engine.cc`.
Tutaj podział jest taki sam: `scan_connect.py` i `scan_raw.py` zajmują się
gniazdami i pakietami, a kolejki, ponawianie i tempo są w `engine.py`. To, czym
różnią się systemy przy surowych pakietach, jest jeszcze niżej, w `wire.py`.

---

## 3. Ścieżka wykonania

```
main()                                  nmap.cc
 └─ nmap_main()                         nmap.cc
     ├─ parsowanie opcji (getopt_long)
     ├─ getpts()                        → lista portów (struct scan_lists)
     ├─ TargetGroup / nextTarget()      → grupy celów
     └─ ultra_scan(targets, ports, SYN_SCAN | CONNECT_SCAN)
         │                              scan_engine.cc:2735
         ├─ UltraScanInfo::Init()        → alokacja HostScanStats na host
         ├─ set_default_port_state()     → stan domyślny (filtered dla -sS/-sT)
         ├─ begin_sniffer()              → tylko skany raw: pcap + filtr BPF
         │
         └─ while (!incompleteHostsEmpty())      ← PĘTLA GŁÓWNA
             ├─ doAnyOutstandingRetransmits()    → timeouty i retransmisje
             ├─ doAnyRetryStackRetransmits()
             ├─ doAnyNewProbes()                 → wysyłka, jeśli sendOK()
             ├─ waitForResponses()
             │   ├─ do_one_select_round()        scan_engine_connect.cc:526  (-sT)
             │   └─ get_pcap_result()            scan_engine_raw.cc          (-sS)
             └─ removeCompletedHosts()
```

`pynmap-basic` też ma jedną pętlę dla wszystkich typów skanów:
`UltraScan._run()` w `engine.py`. Podklasy (`ConnectScanner`, `RawScanner`)
mówią tylko, jak wysłać sondę i jak zrozumieć odpowiedź:

```python
while self.incomplete:
    self._send_timing_pings()                                      # doAnyPings
    self._round_robin("waiting", self._retransmit)                 # doAnyOutstandingRetransmits
    self._round_robin("retry_stack", self._send_from_retry_stack)  # doAnyRetryStackRetransmits
    self._round_robin("ports_todo", self._send_fresh_port)         # doAnyNewProbes
    self._wait_for_replies()                                       # waitForResponses
    self._process_timeouts()                                       # processData
    self._reap(reports)                                            # removeCompletedHosts
```

### Zanim ruszy skan portów

`nmap_main()` nie wczytuje wszystkich celów naraz. Bierze blok do 4096 adresów
(`PING_GROUP_SZ`), sprawdza, które żyją, i dopiero z żywych składa grupy do
skanu portów. Dzięki temu `/16` nie zajmuje pamięci, a pierwsze wyniki widać
szybko.

Wykrywanie hostów to ten sam `ultra_scan()`, tylko elementem kolejki jest
pytanie („echo", „SYN na 443"), a nie port. Pierwsza odpowiedź kończy pracę nad
hostem. W sieci lokalnej nmap pyta przez ARP, także przy `-Pn`, bo i tak
potrzebuje adresu MAC. RTT zmierzone przy okazji staje się początkowym
timeoutem skanu portów.

W `pynmap-basic` odpowiada za to `session.py` (bloki i grupy) oraz
`discovery.py` (pytania).

---

## 4. Kluczowe struktury danych

### `UltraScanInfo` (`scan_engine.h:533`)

Kontekst całego skanu: lista hostów niedokończonych, wskaźnik na pcap,
`GroupScanStats`, typ skanu, zegar. Jeden obiekt na wywołanie `ultra_scan()`.

### `HostScanStats` (`scan_engine.h:336`)

Stan skanowania jednego hosta — najważniejsza struktura w silniku:

- `probes_outstanding` — lista `UltraProbe*` wysłanych bez odpowiedzi
- `retry_stack` — porty do ponowienia (LIFO)
- `timing` — `ultra_timing_vals` tego hosta (cwnd, ssthresh)
- `to` — `timeout_info` tego hosta (srtt, rttvar, timeout)
- `sendOK()` — czy wolno wysłać kolejną sondę
- `allowedTryno()` — ile retransmisji jeszcze wolno (domyślnie jedna)
- `freshPortsLeft()` / `completed()`

### `UltraProbe` (`scan_engine.h:153`)

Jedna sonda. Zawiera unię `IPExtraProbeData` z wariantami dla TCP, UDP,
SCTP i ICMP — bo w C++ trzeba zadeklarować wszystkie możliwe kształty
z góry. W Pythonie `Probe` ma po prostu opcjonalne pola (`sock` dla
connect scanu, `seq`/`sport` dla SYN scanu).

### `ConnectScanInfo` (`scan_engine.h:235`)

Specyficzne dla `-sT`: zarządza `fd_set`-ami i śledzi `maxValidSD`
(najwyższy aktywny deskryptor), bo `select()` tego wymaga. W Pythonie
ta klasa **nie ma odpowiednika** — `selectors` załatwia to samo.

---

## 5. Sterowanie tempem

To najbardziej pouczająca część nmapa: **sterowanie tempem skanu jest
skopiowane z kontroli przepływu TCP**.

### Estymator RTT — `adjust_timeouts2()` (`timing.cc:99`)

Algorytm Jacobsona/Karelsa, ten sam co w stosie TCP (RFC 6298):

```
pierwsza próbka:
    srtt    = delta
    rttvar  = box(5 ms, 2 s, srtt)
    timeout = srtt + 4 * rttvar

kolejne próbki:
    rttdelta = delta - srtt
    srtt    += rttdelta / 8
    rttvar  += (|rttdelta| - rttvar) / 4
    timeout  = srtt + 4 * rttvar
```

Plus sanity-checki: próbki ≥ 8 s są odrzucane, małe ujemne delty
(rozjazd `libpcap` vs `gettimeofday()`) zamieniane na 10 ms, `rttvar`
powyżej 2,3 s ścinane do 2,0 s, a `timeout` przyciskany do
`[MIN_RTT_TIMEOUT, MAX_RTT_TIMEOUT]` = `[100 ms, 10 s]`.

### Okno zatłoczenia — `ultra_timing_vals` (`timing.cc:211–264`)

```
ack()  (przyszła odpowiedź):
    jeśli cwnd < ssthresh:  cwnd += slow_incr * cc_scale      ← slow start
    w przeciwnym razie:     cwnd += ca_incr / cwnd * cc_scale ← congestion avoidance

drop()  (wykryta strata, per-host):
    cwnd     = low_cwnd                      ← kolaps do 1, jak RTO w TCP
    ssthresh = max(in_flight / 1.5, 2)

drop_group()  (ta sama strata, grupowo — łagodniej):
    cwnd     = max(low_cwnd, cwnd / 2)
    ssthresh = max(in_flight / 1.5, 2)
```

`cc_scale()` to sprytny dodatek nmapa, którego nie ma w TCP:

```
cc_scale = min(num_replies_expected / num_replies_received, 50)
```

Im więcej sond zostało bez odpowiedzi, tym **szybciej** rośnie okno za każdą,
która przyszła. W TCP potwierdzany jest każdy segment, a w skanie większość
portów może milczeć z definicji, więc nieliczne odpowiedzi muszą nadrobić za
pozostałe.

### Co jest stratą, a co nie

To najważniejsza różnica między skanerem a TCP. W TCP brak potwierdzenia
**jest** stratą. W skanie brak odpowiedzi zwykle znaczy „firewall", więc
`ultrascan_adjust_timing()` zmniejsza okno tylko w dwóch przypadkach:

1. odpowiedź przyszła dopiero na **ponowioną** sondę, czyli pierwsza zginęła,
2. zamilkł **ping czasowy**, czyli sonda do portu, który już raz odpowiedział.

Sam timeout nie robi nic. Z tego samego powodu cichy port dostaje domyślnie
jedną retransmisję, a `--max-retries` jest tylko sufitem (`allowedTryno()`).

`pynmap-basic` długo robił to źle: zwijał okno do 1 przy każdym timeoucie
i ponawiał każdy cichy port do limitu. Pomiar na 100 portach za regułą `DROP`,
w izolowanej sieci (veth + nftables), bez wykrywania hostów:

| 100 cichych portów | nmap 7.94 | przed poprawką | po poprawce |
|---|---|---|---|
| `-sS -T3` | 21,1 s | > 120 s (przerwany) | 21,0 s |
| `-sT -T4` | 11,0 s | > 120 s (przerwany) | 11,0 s |

### UDP: gdy cisza nic nie mówi

Zamknięty port UDP odpowiada błędem ICMP, a Linux wysyła jednemu odbiorcy
średnio jeden taki błąd na sekundę. Reszta zamkniętych portów milczy, czyli
wygląda jak otwarte.

nmap traktuje to jak zator. Każda odpowiedź dopiero na ponowienie wydłuża przerwę
między sondami (50 ms, 100 ms… do sekundy), a limit prób rośnie. Ponawia od
najnowszej sondy, żeby drążyć kilka portów, zamiast każdemu zmarnować próbę. Nie
wie jednak, które próby miały szansę na odpowiedź, więc przy domieszce portów
milczących próby się kończą, zanim cel zdąży odmówić.

`pynmap-basic` prowadzi osobny rachunek (`icmp_budget.py`): pamięta, kiedy cel
zużył prawo do odpowiedzi, i nie liczy ciszy portów zapytanych w tym czasie.
Pomiar na 12 rodzajach celów, liczba zamkniętych portów podanych jako
`open|filtered`:

| Cel | nmap 7.94 | pynmap |
|---|---|---|
| Linux, 10 zamkniętych i 100 milczących, `-T3` | 3 z 10 (2,0 s) | 0 (7,4 s) |
| Linux, 30 zamkniętych, `-T4` | 13 z 30 (11,4 s) | 0 (24,6 s) |
| Linux, 20 zamkniętych, `-T5` | 12 z 20 (2,7 s) | 0 (14,4 s) |
| 1000 zamkniętych, limit 200/s jak w BSD, `-T3` | 0 (4,6 s) | 0 (5,0 s) |
| 200 zamkniętych i 100 milczących, 10% strat, `-T3` | 0 (11,3 s) | 0 (4,5 s) |

Szybciej niż jeden zamknięty port na sekundę się tu nie da. Dokładność kosztuje
więc tyle, ile trwa czekanie.

### Stałe — `scan_performance_vars::init()` (`timing.cc:267`)

| Parametr | Wartość | Znaczenie |
|---|---|---|
| `low_cwnd` | 1 | minimalne okno |
| `max_cwnd` | 300 | maksimum sond w locie |
| `group_initial_cwnd` | 10 | okno startowe |
| `initial_ssthresh` | 75 | próg slow start → congestion avoidance |
| `slow_incr` | 1 | przyrost w slow start |
| `ca_incr` | 1 (`-T0..3`) / 2 (`-T4..5`) | przyrost w congestion avoidance |
| `cc_scale_max` | 50 | limit skalowania |
| `group_drop_cwnd_divisor` | 2.0 | dzielnik przy stracie (grupowo) |
| `ssthresh_divisor` | 1.5 (`≤T3`) / 1.333 (`T4`) / 1.25 (`T5`) | dzielnik ssthresh |
| `MAX_RETRANSMISSIONS` | 10 | sufit: 11 sond na port, gdy sieć gubi pakiety |

### Szablony `-T0..-T5` (`nmap.cc:1376–1412`)

| Szablon | `scan_delay` | `initial_rtt` | `max_rtt` | `max_retries` | `max_parallelism` |
|---|---|---|---|---|---|
| `-T0` paranoid | 5 min | 5 min | 5 min | 10 | 1 |
| `-T1` sneaky | 15 s | 15 s | 15 s | 10 | 1 |
| `-T2` polite | 400 ms | 1 s | 10 s | 10 | 1 |
| `-T3` normal | 0 | 1 s | 10 s | 10 | dynamiczne |
| `-T4` aggressive | 0 | 500 ms | 1250 ms | 6 | dynamiczne |
| `-T5` insane | 0 | 250 ms | 300 ms | 2 | dynamiczne |

`-T0`, `-T1` i `-T2` wymuszają `max_parallelism = 1`, czyli skan
szeregowy — stąd ich „cichość”. `-T5` dodatkowo ustawia
`host_timeout = 15 min`.

Wszystkie te wartości są odwzorowane w `pynmap/timing.py`
(`TIMING_TEMPLATES`) i sprawdzane testami w `tests/test_timing.py`.

---

## 6. Ciekawostki z kodu

**Zaciemniona obsługa `-T`** (`nmap.cc:1377`). Autorzy zapisali ją żartem jako
jedno wyrażenie z trzema zagnieżdżonymi operatorami `?:` i komunikatem
wyciąganym ze środka innej zmiennej. Warto zerknąć na nią w źródle.

**Skan samego siebie potrafi znaleźć port, którego nie ma.** Gdy jądro
wybierze na port źródłowy dokładnie ten port, który badamy, `connect()`
łączy gniazdo z nim samym. nmap porównuje więc adresy obu końców przy
każdym otwartym porcie (`getsockname()` w `handleConnectResult()`).

**`ENETDOWN` / `ENETRESET` / `ECONNABORTED` = `fatal()`.** nmap przerywa cały
skan, uznając, że sieć padła i dalsze wyniki byłyby bezwartościowe.
`pynmap-basic` jest łagodniejszy: nieznany błąd nie mówi nic o porcie, więc
sonda jest ponawiana, a jeśli to pierwsza wiadomość o hoście, pomija się
hosta i podaje powód. Pozostałe cele są skanowane dalej.

**Wersja też ma znaczenie.** nmap 7.98 (Ubuntu 26.04) podaje wszystkie porty
własnego adresu sieciowego maszyny jako `filtered`. Wersja 7.94 na tej samej
maszynie podaje `closed`, zgodnie z prawdą. Znalazł to test porównawczy w CI.

**Nie wysyłamy RST ręcznie.** Przy SYN scanie port źródłowy nie jest
zabindowany, więc gdy przyjdzie `SYN/ACK`, jądro samo odpowiada `RST`
i półotwarte połączenie znika. nmap opiera się na tym samym
zachowaniu — to nie przeoczenie, a świadoma decyzja.

Na Windowsie jest inaczej, bo zapora w ustawieniach domyślnych ten `RST`
zatrzymuje (zmierzone na Windows Server 2025: z zaporą nie wyszedł ani razu, bez
niej za każdym razem). Cel trzyma tam połączenie, aż minie jego własny limit,
zwykle kilkadziesiąt sekund. `-sT` zamyka połączenia sam, więc go to nie dotyczy.

---

## 7. Co przeczytać, w jakiej kolejności

Jeśli chcesz wejść w oryginalne źródła:

1. **`scan_engine.h`** (696 linii) — same deklaracje. Przeczytaj
   `HostScanStats` i `UltraProbe`; bez nich reszta jest nieczytelna.
2. **`timing.h` + `timing.cc:99–300`** — estymator RTT i cwnd.
   Najbardziej samodzielny i najlepiej skomentowany fragment nmapa.
3. **`scan_engine_connect.cc`** (664 linie) — najprostszy backend.
   Zacznij od `handleConnectResult()` i `do_one_select_round()`.
4. **`scan_engine.cc:2735`** (`ultra_scan`) — pętla główna. Czytaj
   od końca pliku.
5. **`scan_engine_raw.cc:1700–2100`** — interpretacja odpowiedzi
   TCP i ICMP w SYN scanie.

Dopiero potem `output.cc`, `service_scan.cc` (`-sV`), `osscan2.cc` (`-O`)
i `FPEngine.cc` (`-O` dla IPv6), ale to już osobne podsystemy, nie silnik
skanowania.

---

## Źródła

- Drzewo źródeł nmapa: `https://github.com/nmap/nmap` (7.993SVN, commit `68739db`)
- Dokumentacja timingu: `https://nmap.org/book/man-performance.html`
- Opis technik skanowania: `https://nmap.org/book/man-port-scanning-techniques.html`
- RFC 6298 — algorytm RTO w TCP (Jacobson/Karels)
- RFC 5681 — kontrola przepływu TCP (slow start, congestion avoidance)
- RFC 1071 — suma kontrolna internetowa
