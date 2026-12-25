# Plan rozwoju

Stan na grudzień 2026, wersja 0.4. Oznaczenia: **[S]** dzień–dwa, **[M]**
tydzień, **[L]** kilka tygodni, **[XL]** osobny projekt.

**Jest:** 9 z 14 typów skanu portów (`-sS -sT -sU -sA -sW -sF -sN -sX -sM`)
i `--scanflags`, wykrywanie hostów (ARP, ICMP, TCP, UDP), wersje usług (`-sV`),
skanowanie grupami, limity tempa, `-oN`/`-oG`/`-oX`/`-oJ`. Wyniki i czasy zgodne
z nmapem, sprawdzane w CI.

**Nie ma** skryptów i rozpoznawania systemu (`-O`). To one dzielą ten projekt
od nmapa.

| | Element | Koszt | Po co |
|---|---|---|---|
| 1 | [Skrypty](#1-skrypty-l) | L | tu Python ma przewagę nad C++ |
| 2 | [IPv6 w skanach surowych](#2-ipv6-w-skanach-surowych-m) | M | dziś IPv6 obsługują tylko `-sT` i `-sU` |
| 3 | [Skany surowe na Windowsie i macOS](#3-skany-surowe-poza-linuksem-l) | L | dziś tylko Linux |
| 4 | [System operacyjny](#4-system-operacyjny--o-xl) | XL | |
| 5 | [Drobniejsze rzeczy](#5-drobniejsze-rzeczy) | S–M | |

---

## 1. Skrypty **[L]**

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

Dobre pierwsze skrypty to te, które mówią więcej niż `-sV`: `ssl-cert`,
`ssh-hostkey`, `http-title`, `snmp-info`, `mqtt-subscribe`, `modbus-discover`.

---

## 2. IPv6 w skanach surowych **[M]**

Do wysłania SYN-a wystarczy gniazdo surowe TCP, w którym nagłówek IP buduje
jądro. Dochodzi suma kontrolna z innym pseudonagłówkiem, ICMPv6 z innymi typami
i NDP zamiast ARP. Wykrywanie hostów w sieci lokalnej trzeba oprzeć na
multicaście, bo `/64` nie da się przejrzeć po kolei.

---

## 3. Skany surowe poza Linuksem **[L]**

- **Windows:** Npcap przez `ctypes` i `wpcap.dll`, z budowaniem ramek
  ethernetowych.
- **macOS i BSD:** wysyłanie działa, brakuje odbioru. Trzeba czytać
  `/dev/bpf`; instrukcje filtra z `bpf.py` mają tam ten sam format.

Pierwszy krok to wydzielenie z `scan_raw.py` odbioru pakietów, żeby każdy
system miał własny.

---

## 4. System operacyjny (`-O`) **[XL]**

nmap wysyła 16 sond i z odpowiedzi wylicza cechy stosu TCP/IP: przyrost numerów
sekwencyjnych, kolejność opcji, rozmiary okna, reakcje na nietypowe flagi.
Potem szuka najbliższego z ok. 5700 odcisków w `nmap-os-db`, również na NPSL.

Realny zakres to wyliczyć cechy i pokazać je, a dopasowywać do bazy z systemu,
jeśli jest nmap. Tani krok pośredni **[S]**: zgadywanie z samego TTL i okna
(64 to zwykle Linux, 128 Windows, 255 sprzęt sieciowy).

---

## 5. Drobniejsze rzeczy

| Element | Koszt | Uwagi |
|---|---|---|
| `--packet-trace` | S | log pakietów; najbardziej pomaga przy nauce |
| `--stats-every`, stan po klawiszu | S | liczniki już są |
| `servicefp` w `-oX` | S | odcisk nieznanej usługi w formacie nmapa |
| `-sO` (protokoły IP) | S | tablica ICMP jest gotowa |
| `-PO` | S | ping dowolnym protokołem IP |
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
- **Własna lista popularnych portów.** Wbudowana ma 198 pozycji TCP i 102 UDP,
  więc bez nmapa w systemie domyślny skan jest krótszy niż 1000 portów.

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
