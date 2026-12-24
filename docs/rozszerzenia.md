# Plan rozwoju

Stan na grudzień 2026, wersja 0.2. Oznaczenia: **[S]** dzień–dwa, **[M]**
tydzień, **[L]** kilka tygodni, **[XL]** osobny projekt.

**Jest:** 8 z 14 typów skanu portów (`-sS -sT -sA -sW -sF -sN -sX -sM`)
i `--scanflags`, wykrywanie hostów (ARP, ICMP, TCP), skanowanie grupami,
limity tempa, `-oN`/`-oG`/`-oX`/`-oJ`. Wyniki i czasy zgodne z nmapem,
sprawdzane w CI.

**Nie ma** żadnego z systemów rozpoznawania (`-sV`, `-O`, skrypty) ani UDP.
To one dzielą ten projekt od nmapa.

| | Element | Koszt | Po co |
|---|---|---|---|
| 1 | [Skan UDP](#1-skan-udp--su-l) | L | DNS, SNMP, mDNS, CoAP: większość IoT |
| 2 | [Wersje usług](#2-wersje-usług--sv-xl) | XL | „8080 open" to za mało, żeby coś z tym zrobić |
| 3 | [Skrypty](#3-skrypty-l) | L | tu Python ma przewagę nad C++ |
| 4 | [IPv6 w skanach surowych](#4-ipv6-w-skanach-surowych-m) | M | dziś IPv6 obsługuje tylko `-sT` |
| 5 | [Skany surowe na Windowsie i macOS](#5-skany-surowe-poza-linuksem-l) | L | dziś tylko Linux |
| 6 | [System operacyjny](#6-system-operacyjny--o-xl) | XL | |
| 7 | [Drobniejsze rzeczy](#7-drobniejsze-rzeczy) | S–M | |

---

## 1. Skan UDP (`-sU`) **[L]**

| Odpowiedź | Stan |
|---|---|
| datagram UDP | `open` |
| ICMP 3, kod 3 (port unreachable) | `closed` |
| ICMP 3, inny kod | `filtered` |
| cisza | `open\|filtered` |

Kolejki, retransmisje, dopasowanie cytatu z ICMP i filtr jądra już są.
Zostają trzy rzeczy, przez które to nie jest „`-sS` z innym protokołem":

1. **Limit ICMP w jądrze.** Linux wysyła do jednego odbiorcy średnio jeden
   błąd ICMP na sekundę (`net.ipv4.icmp_ratelimit`). Jeśli skaner tego nie
   zauważy, zamknięte porty wyjdą jako `open|filtered`. Trzeba zwalniać, gdy
   odpowiedzi przestają przychodzić. Silnik umie już wydłużać przerwy
   (`scan_delay`), ale musi się nauczyć, kiedy to robić przy UDP.
2. **Treść sond.** Pusty datagram na port 53 albo 161 zwykle nic nie zwróci.
   nmap bierze treść z `nmap-service-probes`, którego licencja (NPSL) nie
   pozwala dołączyć do tego projektu. Potrzebny jest własny zestaw: DNS, SNMP,
   NTP, NetBIOS, mDNS, SSDP, CoAP, IKE.
3. **`open|filtered` jako zwykły wynik.** Większość portów UDP tak wyjdzie,
   więc raport musi jasno mówić, co to znaczy.

---

## 2. Wersje usług (`-sV`) **[XL]**

Jak robi to nmap:

1. łączy się i **nic nie wysyła**, czeka do 5 s na powitanie (SSH, SMTP, FTP),
2. jeśli cisza, wysyła kolejne sondy, od najczęściej skutecznych,
3. dopasowuje odpowiedź do wzorców; słabsze dopasowanie zawęża dalsze sondy.

Plik `nmap-service-probes` ma ok. 180 sond i 12 tysięcy wzorców, ale nie wolno
go tu dołączyć. Można czytać systemowy, jak dziś `nmap-services`, albo napisać
własny, mały zestaw dla kilkudziesięciu usług. Drugie więcej uczy.

W Pythonie część pracy odpada: wyrażenia regularne ma `re`, a TLS `ssl`.

---

## 3. Skrypty **[L]**

nmap wbudowuje interpreter Lua i ok. 7500 linii kodu klejącego. Tu interpreter
już jest. Minimalny skrypt mógłby wyglądać tak:

```python
# scripts/http_title.py
CATEGORIES = ["default", "discovery", "safe"]
PORTS = [80, 443, 8080]

def action(host, port, ctx):
    body = ctx.http_get(host.ip, port.port, "/")
    if m := re.search(rb"<title>(.*?)</title>", body, re.I | re.S):
        return {"title": m[1].decode(errors="replace").strip()}
```

Do zrobienia: `--script`, `--script-args`, `-sC`, kategorie i wyniki w każdym
formacie wyjścia. Dwie decyzje trzeba podjąć na początku:

- **Izolacja.** Skrypt to dowolny kod. Minimum to osobny proces i limit czasu,
  razem z uczciwą informacją, że to nie jest piaskownica.
- **Co jest domyślne.** Kategorie `intrusive`, `dos` i `exploit` nie mogą być.

Dobre pierwsze skrypty: `mqtt-info` (1883), `modbus-discover` (502),
`snmp-info` (161), `upnp-info` (1900), `esphome-info` (6053),
`home-assistant-detect` (8123), `ssl-cert`, `ssh-hostkey`.

---

## 4. IPv6 w skanach surowych **[M]**

Do wysłania SYN-a wystarczy gniazdo surowe TCP, w którym nagłówek IP buduje
jądro. Dochodzi suma kontrolna z innym pseudonagłówkiem, ICMPv6 z innymi typami
i NDP zamiast ARP. Wykrywanie hostów w sieci lokalnej trzeba oprzeć na
multicaście, bo `/64` nie da się przejrzeć po kolei.

---

## 5. Skany surowe poza Linuksem **[L]**

- **Windows:** Npcap przez `ctypes` i `wpcap.dll`, z budowaniem ramek
  ethernetowych.
- **macOS i BSD:** wysyłanie działa, brakuje odbioru. Trzeba czytać
  `/dev/bpf`; instrukcje filtra z `bpf.py` mają tam ten sam format.

Pierwszy krok to wydzielenie z `scan_raw.py` odbioru pakietów, żeby każdy
system miał własny.

---

## 6. System operacyjny (`-O`) **[XL]**

nmap wysyła 16 sond i z odpowiedzi wylicza cechy stosu TCP/IP: przyrost numerów
sekwencyjnych, kolejność opcji, rozmiary okna, reakcje na nietypowe flagi.
Potem szuka najbliższego z ok. 5700 odcisków w `nmap-os-db`, również na NPSL.

Realny zakres to wyliczyć cechy i pokazać je, a dopasowywać do bazy z systemu,
jeśli jest nmap. Tani krok pośredni **[S]**: zgadywanie z samego TTL i okna
(64 to zwykle Linux, 128 Windows, 255 sprzęt sieciowy).

---

## 7. Drobniejsze rzeczy

| Element | Koszt | Uwagi |
|---|---|---|
| `--packet-trace` | S | log pakietów; najbardziej pomaga przy nauce |
| `--stats-every`, stan po klawiszu | S | liczniki już są |
| `-sO` (protokoły IP) | S | tablica ICMP jest gotowa |
| `-PU`, `-PO` | S | po zrobieniu UDP |
| `-e <interfejs>`, `--randomize-hosts` | S | |
| `--resume` | M | trzeba zapisywać stan kolejek |
| `-sI` (idle scan) | L | przewidywanie IP ID hosta pośredniczącego |
| `-f`, `-D`, `--badsum`, `--data-length` | M | przydatne do testowania własnego IDS; każda z opisem, jak to widać po stronie obrony |

Poza zakresem na stałe: dołączanie plików danych nmapa, SCTP, `-b`.

---

## Jakość kodu

- **`mypy --strict` w CI.** Adnotacje są w całym kodzie, ale nikt ich nie
  sprawdza.
- **Pomiar czasu w CI.** Test porównawczy wykryje skan wyraźnie wolniejszy niż
  w nmapie, ale nie wzrost zużycia procesora przy tysiącach hostów.
- **Własna lista popularnych portów.** Wbudowana ma 176 pozycji, więc bez
  nmapa w systemie domyślny skan jest krótszy niż 1000 portów.

### Czego nauczyło testowanie

Każdy test powinien umieć oblać. Najprościej to sprawdzić, psując kod
i patrząc, czy coś się zaświeci. Takie próby znalazły testy, które wyglądały
dobrze i nie chroniły niczego, oraz opcje bez żadnego testu:

| Co miało być sprawdzone | Dlaczego nie było |
|---|---|
| próg okna grupy | test powtarzał błędny wzór z kodu |
| domyślna liczba portów | test porównywał stałą z nią samą |
| brak deskryptorów | warunek `stan != UNKNOWN` był prawdziwy zawsze |
| `--min-rate`, `--max-rate` | nie było testu |

Druga lekcja: najwięcej błędów znalazło porównanie z prawdziwym nmapem i skan
całej sieci, a nie testy jednostkowe. Test jednostkowy sprawdza to, o czym
autor pomyślał.
