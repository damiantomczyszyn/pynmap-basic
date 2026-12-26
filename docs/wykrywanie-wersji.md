# Wykrywanie usług i ich wersji (`-sV`)

Numer portu mówi tylko, co zwykle na nim działa. `-sV` pyta samą usługę:

```
$ sudo python3 -m pynmap -sS -sV -T4 -n -p 22,53,80,443,3306,6379 10.98.0.2
PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 10.2p1 Ubuntu 2ubuntu3.8 (Ubuntu Linux; protocol 2.0)
53/tcp   open  domain   ISC BIND 9.20.24-1ubuntu0.5 (Ubuntu Linux)
80/tcp   open  http     nginx 1.28.3
443/tcp  open  ssl/http nginx 1.28.3
3306/tcp open  mysql    MariaDB (unauthorized)
6379/tcp open  redis    Redis key-value store 8.0.5
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

Jak to czytać:

| Zapis | Znaczenie |
|---|---|
| `ssh` | usługa się przedstawiła |
| `http?` | nikt nie rozpoznał odpowiedzi, nazwa pochodzi tylko z numeru portu |
| `ssl/http` | HTTP wewnątrz TLS |
| `tcpwrapped` | port przyjmuje połączenie i zaraz je zrywa: ktoś słucha, ale nie z nami |

`-sV` działa ze wszystkimi skanami portów, na każdym systemie i bez uprawnień
większych, niż wymaga sam skan. Pyta porty `open` i `open|filtered`; jeśli taki
niepewny port odpowie, staje się `open`.

---

## Jak to działa

Dla każdego portu osobno, kilkadziesiąt portów naraz (`service_scan.py`):

1. **Łączymy się i milczymy.** SSH, FTP, SMTP czy MySQL odzywają się pierwsze.
2. **Pytamy tym, co pasuje do portu**, na przykład zapytaniem HTTP na 80.
3. **Potem resztą**, od pytań najczęściej skutecznych, aż do `--version-intensity`.

Po każdej porcji danych odpowiedź przechodzi przez wzorce z bazy
(`service_probes.py`). Dokładne dopasowanie kończy pracę. Ogólne („to jakieś
FTP") zawęża dalsze pytania do tych, które znają FTP. Gdy odpowiedziało TLS,
wszystko zaczyna się od nowa wewnątrz szyfrowanego połączenia.

W UDP nikt nie mówi pierwszy, ale odpowiedź zebrał już zwykle sam skan `-sU`,
więc zaczynamy od niej.

### Ile to trwa

| Port | Czas |
|---|---|
| usługa, która sama się przedstawia | ułamek sekundy |
| usługa, która czeka na pytanie | 4–6 s |
| milczy na wszystko, sama wbudowana baza | 40 s |
| milczy na wszystko, z bazą nmapa | 2,5 min (tyle samo potrzebuje nmap) |

Porty idą równolegle (20 naraz, z `-T4` 30, z `-T5` 40), więc o czasie decyduje
najwolniejszy. `--version-light` zadaje tylko kilka pytań i z milczącym portem
kończy po 20–26 s.

---

## Skąd są wzorce

| Sytuacja | Baza |
|---|---|
| nmapa nie ma w systemie | wbudowana: 74 pytania, 270 wzorców |
| nmap jest zainstalowany | jego `nmap-service-probes`, uzupełniony o wbudowaną |
| `--versiondb-add PLIK` | jedna z powyższych i Twój plik, który ma pierwszeństwo |
| `--versiondb PLIK` | tylko ten plik |

Wbudowaną bazę (`pynmap/service-probes`) napisaliśmy od zera. Zna popularne
serwery, a najlepiej dom i IoT: Home Assistanta, ESPHome, MQTT, Zigbee2MQTT,
Node-RED, Shelly, Tasmotę, WLED, gniazdka Kasa i Tapo, żarówki WiZ, LIFX
i Yeelight, kamery ONVIF, KNX, BACnet i sterowniki PLC. Każdy wzorzec ma próbkę
odpowiedzi w `tests/service_samples.py`: niecała jedna trzecia pochodzi
z uruchomionych programów, reszta ze specyfikacji i dokumentacji.

Gdy obie bazy rozpoznają tę samą odpowiedź, produkt i wersję podaje nmap,
a wbudowana dopisuje w nawiasie, co stoi za serwerem:
`aiohttp 3.14.5 (Python 3.13; ESPHome dashboard)`.

---

## Własne urządzenie, krok po kroku

Załóżmy, że ESP32 na porcie 5000 po połączeniu wysyła wiersz
`CZUJNIK v1.4 sypialnia`, a na 5080 ma stronę WWW.

**1. Sprawdź, co widać.** Odpowiedzi, której nikt nie rozpoznał, program nie
wyrzuca, tylko pokazuje w postaci gotowej do wklejenia do wzorca:

```
$ python3 -m pynmap -sT -sV -p 5000,5080 192.168.1.50
PORT     STATE SERVICE VERSION
5000/tcp open  upnp?
5080/tcp open  http    (title: Stacja pogody 2.1)
Odpowiedzi, których baza wzorców nie zna:
  5000/tcp na NULL: CZUJNIK v1\.4 sypialnia\r\n
```

`NULL` to nazwa pytania. Tu znaczy, że urządzenie odezwało się samo.

**2. Zapisz wzorce**, na przykład w `moje-urzadzenia.txt`:

```
# Port, na którym urządzenie przedstawia się samo
Probe TCP NULL q||
match czujnik m|^CZUJNIK v([\d.]+) (\w+)| p/Mój czujnik/ v/$1/ i/$2/ d/ESP32 device/

# Strona WWW
Probe TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|
match http m|^HTTP/1\.[01] 200 .*<title>Stacja pogody ([\d.]+)|s p/Stacja pogody/ v/$1/ d/ESP32 device/
```

**3. Skanuj z tym plikiem:**

```
$ python3 -m pynmap -sT -sV --versiondb-add moje-urzadzenia.txt -p 5000,5080 192.168.1.50
PORT     STATE SERVICE VERSION
5000/tcp open  czujnik Mój czujnik 1.4 (sypialnia)
5080/tcp open  http    Stacja pogody 2.1
Service Info: Device: ESP32 device
```

Gdy coś się nie zgadza, `--version-trace` pokazuje każde pytanie i numer wiersza,
który rozpoznał odpowiedź. Błąd w pliku program zgłasza przed skanem.

---

## Format pliku

Ten sam co w nmapie, więc plik działa w obu programach.

| Wiersz | Znaczenie |
|---|---|
| `Probe TCP nazwa q\|treść\|` | pytanie; pusta treść to czekanie na powitanie |
| `match usługa m\|wzorzec\| ...` | rozpoznaje na pewno |
| `softmatch usługa m\|wzorzec\|` | rozpoznaje tylko rodzaj, pytamy dalej |
| `ports 5000,8000-8010`, `sslports ...` | na tych portach to pytanie idzie pierwsze |
| `rarity 1`…`9` | jak wysokiej `--version-intensity` wymaga na innych portach |
| `fallback nazwa` | użyj też wzorców innego pytania |
| `totalwaitms 5000` | ile czekać na odpowiedź |
| `Exclude T:9100-9107` | tych portów nie pytaj |

- Zamiast `|` może stać dowolny znak, którego nie ma w środku: `m=^a|b=`.
- `\r`, `\n`, `\0` i `\x1b` działają w treści pytania i we wzorcu. Flaga `s` po
  wzorcu: kropka pasuje też do końca wiersza. Flaga `i`: wielkość liter bez
  znaczenia.
- Po wzorcu: `p/produkt/`, `v/wersja/`, `i/informacje/`, `h/nazwa hosta/`,
  `o/system/`, `d/rodzaj urządzenia/`, `cpe:/a:producent:program:wersja/`.
- W tych polach `$1` to pierwsza grupa ze wzorca. `$P(1)` pomija znaki
  niedrukowalne, `$SUBST(1,"_",".")` podmienia tekst, a `$I(1,">")` czyta liczbę
  binarną (`<` to najmłodszy bajt na początku).
- Wygrywa pierwszy pasujący wzorzec, więc szczegółowe pisz przed ogólnymi.

---

## Zanim zapytasz

- **To widać.** Usługi zapisują nietypowe zapytania w dziennikach, IDS je rozpozna,
  a niektóre serwery blokują adres po kilku nieudanych połączeniach.
- **Drukarki** drukują wszystko, co przyjdzie na porty 9100–9107, więc te porty są
  pomijane. `--allports` to wyłącza.
- **Sterowniki PLC** pytamy tylko o tożsamość. Mimo to w instalacji, od której coś
  zależy, skanuj w oknie serwisowym.

---

## Różnice względem nmapa

Z tą samą bazą wzorców wynik jest ten sam. `ci/nmap_diff.py` uruchamia ponad 200
sztucznych usług TCP i 35 UDP i porównuje każde pole `<service>` z `-oX`.

Świadome różnice:

- Zaczynamy od odpowiedzi, którą dostał skan UDP. Usług takich jak OpenVPN nie da
  się zapytać dwa razy, a `open|filtered` nie dostaje drugi raz tych samych pytań.
- `-sV` nie uruchamia skryptów. nmap dokłada wtedy 46 swoich (kategoria `version`)
  i to one podają na przykład wersję brokera MQTT. Wbudowana baza robi to zwykłym
  wzorcem, a do szczegółów są [osobne skrypty](skrypty.md).
- Zamiast prośby o wysłanie „odcisku" nieznanej usługi na nmap.org pokazujemy samą
  odpowiedź.
- Przy pominiętym porcie drukarki widać powód: „Excluded from version scan".
- Portu UDP, którego nie zapytaliśmy, nie nazywamy `tcpwrapped`.

**Wrogie odpowiedzi.** Wzorce to wyrażenia regularne, a treść odpowiedzi wybiera
druga strona. nmap ogranicza liczbę kroków biblioteki PCRE. `re` w Pythonie nie ma
takiego limitu i spreparowana odpowiedź mogłaby zająć skaner na długie minuty.
Dlatego wzorce o wykładniczym koszcie są upraszczane przy wczytaniu, a pozostałe
sprawdzamy najpierw na coraz dłuższych początkach odpowiedzi i po ćwierć sekundy
rezygnujemy.
