# Plan rozwoju

Stan na grudzień 2026, wersja 0.7. Oznaczenia: **[S]** dzień–dwa, **[M]**
tydzień, **[L]** kilka tygodni, **[XL]** osobny projekt.

**Jest:** 9 z 14 typów skanu portów (`-sS -sT -sU -sA -sW -sF -sN -sX -sM`)
i `--scanflags`, wykrywanie hostów (ARP, ICMP, TCP, UDP), wersje usług (`-sV`),
skrypty (`-sC`, `--script`), śledzenie trasy (`--traceroute`), skanowanie grupami,
limity tempa, `-oN`/`-oG`/`-oX`/`-oJ`. Skany surowe działają na Linuksie i, przez
Npcapa, na Windowsie. Wyniki i czasy zgodne z nmapem, sprawdzane w CI.

**Nie ma** rozpoznawania systemu (`-O`), ostatniego brakującego składnika `-A`.

| | Element | Koszt | Po co |
|---|---|---|---|
| 1 | [Więcej skryptów](#1-więcej-skryptów-sm) | S–M | mamy 26, nmap ponad 600 |
| 2 | [IPv6 w skanach surowych](#2-ipv6-w-skanach-surowych-m) | M | dziś IPv6 obsługują tylko `-sT` i `-sU` |
| 3 | [Skany surowe na macOS](#3-skany-surowe-na-macos-m) | M | dziś Linux i Windows |
| 4 | [System operacyjny](#4-system-operacyjny--o-xl) | XL | ostatni brakujący składnik `-A` |
| 5 | [Drobniejsze rzeczy](#5-drobniejsze-rzeczy) | S–M | |

---

## 1. Więcej skryptów **[S–M]**

Silnik jest gotowy ([`skrypty.md`](skrypty.md)), więc każdy następny to jeden plik.
Najbardziej brakuje:

| Skrypt | Koszt | Co powie |
|---|---|---|
| `ssl-enum-ciphers` | M | słabe szyfry i stare wersje TLS; trzeba samemu układać ClientHello |
| `rdp-ntlm-info` | M | nazwa, domena i wersja Windowsa z pulpitu zdalnego |
| `snmp-info`, `snmp-interfaces` | S | wersja, interfejsy i adresy |
| `modbus-discover` | S | sterowniki PLC i falowniki; kategoria `intrusive` |
| `tasmota-info`, `wled-info`, `zigbee2mqtt-info` | S | trzeba sprawdzić na prawdziwym urządzeniu |

W samym silniku nie ma zależności między skryptami (`dependencies` w nmapie),
skryptów uruchamianych przed całym skanem (`prerule`) i po nim. Pierwsze przydałyby
się do rozgłaszania: jedno pytanie mDNS do całej sieci zamiast pytania każdego
hosta z osobna.

---

## 2. IPv6 w skanach surowych **[M]**

Na Linuksie do wysłania SYN-a wystarczy gniazdo surowe TCP, w którym nagłówek IP
buduje jądro. Na Windowsie trzeba zbudować całą ramkę. Dochodzi suma kontrolna
z innym pseudonagłówkiem, ICMPv6 z innymi typami i NDP zamiast ARP. Wykrywanie
hostów w sieci lokalnej trzeba oprzeć na multicaście, bo `/64` nie da się
przejrzeć po kolei.

---

## 3. Skany surowe na macOS **[M]**

Skanery nie wiedzą, na jakim są systemie: dostają „kabel" z `wire.py`, który
wysyła i odbiera pakiety. Linux ma `RawSockets`, Windows `NpcapWire`, więc na
macOS i BSD brakuje trzeciej takiej klasy. Wysyłanie działa tam przez surowe
gniazdo, a odbierać trzeba z `/dev/bpf`; instrukcje filtra z `bpf.py` mają tam
ten sam format. CI ma już macOS, na którym da się to sprawdzić.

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
| `servicefp` w `-oX` | S | odcisk nieznanej usługi w formacie nmapa |
| `--traceroute` dla IPv6 na Windowsie i macOS | S | `Icmp6SendEcho2` i gniazdo ICMPv6; dziś tylko Linux |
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
