# Plan rozwoju

Stan na styczeń 2027, wersja 0.9. Oznaczenia: **[S]** dzień–dwa, **[M]**
tydzień, **[L]** kilka tygodni, **[XL]** osobny projekt.

**Jest:** 9 z 14 typów skanu portów (`-sS -sT -sU -sA -sW -sF -sN -sX -sM`)
i `--scanflags`, wykrywanie hostów (ARP, ICMP, TCP, UDP), wersje usług (`-sV`),
system (`-O`), skrypty (`-sC`, `--script`), śledzenie trasy (`--traceroute`), czyli
całe `-A`, skanowanie grupami, limity tempa, `-oN`/`-oG`/`-oX`/`-oJ`. Skany surowe
i `-O` działają na Linuksie i, przez Npcapa, na Windowsie. Wyniki i czasy zgodne
z nmapem, sprawdzane w CI.

| | Element | Koszt | Po co |
|---|---|---|---|
| 1 | [Więcej skryptów](#1-więcej-skryptów-sm) | S–M | mamy 34, nmap ponad 600 |
| 2 | [IPv6 w skanach surowych](#2-ipv6-w-skanach-surowych-m) | M | dziś IPv6 obsługują tylko `-sT` i `-sU` |
| 3 | [Skany surowe na macOS](#3-skany-surowe-na-macos-m) | M | dziś Linux i Windows |
| 4 | [Więcej systemów w bazie `-O`](#4-więcej-systemów-w-bazie--o-s) | S | mamy 17 wpisów, nmap ok. 6000 |
| 5 | [Drobniejsze rzeczy](#5-drobniejsze-rzeczy) | S–M | |

---

## 1. Więcej skryptów **[S–M]**

Silnik jest gotowy ([`skrypty.md`](skrypty.md)), więc każdy następny to jeden plik.
Najbardziej brakuje:

| Skrypt | Koszt | Co powie |
|---|---|---|
| `ssh2-enum-algos`, `ssh-auth-methods` | S | stare algorytmy SSH i czy serwer wpuszcza na samo hasło |
| `smb-protocols` | S | czy Windows albo NAS mówi jeszcze starym SMBv1 |
| `rtsp-methods` | S | kamery IP |
| `mysql-info`, `ntp-info` | S | wersja bazy danych i serwera czasu |
| mostek Philips Hue | S | trzeba sprawdzić na prawdziwym urządzeniu |

Na urządzeniach warto też sprawdzić `tasmota-info`, `wled-info` i `shelly-info`, bo
powstały bez nich.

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

`-O` przez IPv6 to osobny temat **[XL]**: nmap nie porównuje tam odcisków, tylko
pyta model wyuczony na zebranych odpowiedziach.

---

## 3. Skany surowe na macOS **[M]**

Skanery nie wiedzą, na jakim są systemie: dostają „kabel" z `wire.py`, który
wysyła i odbiera pakiety. Linux ma `RawSockets`, Windows `NpcapWire`, więc na
macOS i BSD brakuje trzeciej takiej klasy. Razem ze skanami ruszy tam też `-O`.

Wysyłanie działa przez surowe gniazdo, z jednym haczykiem: długość pakietu
i przesunięcie fragmentu w nagłówku IP muszą mieć kolejność bajtów procesora,
a nie sieci. Odbierać trzeba z `/dev/bpf`; instrukcje filtra z `bpf.py` mają tam
ten sam format. CI ma już macOS, na którym da się to sprawdzić.

---

## 4. Więcej systemów w bazie `-O` **[S]**

Bez nmapa w systemie zostaje wbudowana baza, a w niej tylko to, co dało się
uruchomić w maszynach wirtualnych i w CI. Brakuje prawdziwego sprzętu: ESP32
z ESPHome, Windowsa 10, Androida, routera, kamery, drukarki.

Każdy następny wpis to kilka minut, jeśli ma się urządzenie pod ręką: skan z `-O -vv`,
wklejony odcisk i nazwa
([krok po kroku](wykrywanie-systemu.md#własne-urządzenie-krok-po-kroku)).
Wpis sprawdzony na dwóch egzemplarzach albo wersjach można przenieść do `pynmap/os-db`.

---

## 5. Drobniejsze rzeczy

| Element | Koszt | Uwagi |
|---|---|---|
| `servicefp` w `-oX` | S | odcisk nieznanej usługi w formacie nmapa |
| `--traceroute` dla IPv6 na Windowsie i macOS | S | `Icmp6SendEcho2` i gniazdo ICMPv6; dziś tylko Linux |
| `-sO` (protokoły IP) | S | tablica ICMP jest gotowa |
| `-PO` | S | ping dowolnym protokołem IP |
| `-e <interfejs>`, `--randomize-hosts` | S | |
| `-PE` bez uprawnień na Windowsie | S | przez `IcmpSendEcho`, którego używa już `--traceroute` |
| ARP bez uprawnień na Linuksie | S | datagram do sąsiada, a potem odczyt `/proc/net/arp` |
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

Trzecia: udawany serwer wie o protokole tyle, co jego autor, więc zgadza się także
z jego pomyłkami. Tego nie powiedział żaden udawany:

| Co robi prawdziwy | Skąd to wiemy |
|---|---|
| urządzenie SNMP numeruje adresy IP 1, 2, 3, choć wiersz ma się nazywać jak adres | nagrania z urządzeń |
| w polu na adres MAC bywa numer portu | nagrania z urządzeń |
| pyModbusTCP na pierwsze pytanie `modbus-discover` zrywa połączenie | uruchomiona biblioteka |
| pymodbus pod numerem 0 podstawia pierwsze lepsze urządzenie | uruchomiona biblioteka |
| Zigbee2MQTT bez hasła przyjmuje i uruchamia cudzy kod | uruchomiony program |
