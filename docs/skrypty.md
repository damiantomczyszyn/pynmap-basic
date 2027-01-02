# Skrypty (`-sC`, `--script`)

`-sV` mówi, jaki program działa na porcie. Skrypty idą o krok dalej i pytają
o szczegóły: czy strona ma hasło, do kiedy ważny jest certyfikat, co wysyłają
czujniki przez MQTT. Prawdziwy Home Assistant i ESPHome w sieci testowej:

```
$ sudo python3 -m pynmap -sS -sU -n -p T:6053,8123,U:5353 -sC 10.98.0.2
PORT     STATE SERVICE
6053/tcp open  esphome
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
8123/tcp open  http
| home-assistant-info: 
|   Login methods: 
|_    Home Assistant Local
| http-robots.txt: 1 disallowed entry 
|_/
|_http-title: Home Assistant
5353/udp open  zeroconf
| dns-service-discovery: 
|   8123/tcp home-assistant: 
|     ipv4: 10.98.0.2
|     name: Dom
|     TXT: 
|       location_name=Dom
|       version=2026.2.3
|_      internal_url=http://10.98.0.2:8123
```

Działa na każdym systemie i bez uprawnień większych, niż wymaga sam skan.

---

## Jak wybrać skrypty

```bash
# urządzenia w domu: strony WWW, Home Assistant, Zigbee2MQTT, ESPHome, MQTT, dyski sieciowe
python3 -m pynmap -sT -sC --open -T4 -p 22,80,443,445,1883,6053,8080,8123 192.168.1.0/24
```

```bash
# to, co widać tylko przez UDP: mDNS, UPnP, SNMP, NetBIOS
python3 -m pynmap -sU -sC --open -T4 -p 53,137,161,1900,5353 192.168.1.0/24
```

Porty są wypisane, bo listy nmapa (`-F`, a także domyślny tysiąc) nie obejmują 1883,
6053 ani 8123.

| Opcja | Co uruchamia |
|---|---|
| `-sC` | zestaw domyślny |
| `--script ssl-cert,ssh-hostkey` | te dwa |
| `--script "http-*"` | wszystkie, których nazwa pasuje |
| `--script "default and not http-*"` | wyrażenie: nazwy i kategorie, `and`, `or`, `not`, nawiasy |
| `--script moj.py`, `--script katalog/` | własne pliki |
| `-sC --script banner` | domyślne i jeszcze jeden |
| `--script +banner` | plus: na wszystkich otwartych portach, bez patrzenia na numer |
| `-A` | `-O`, `-sV`, `-sC` i `--traceroute` razem |

Skrypt sam wybiera porty. Bez `-sV` zgaduje po numerze, więc strony WWW na porcie
7777 nie zauważy. Z `-sV` liczy się to, co usługa sama o sobie powiedziała.

| Opcja | Do czego |
|---|---|
| `--script-help all` | opis i argumenty każdego skryptu |
| `--script-args http-title.path=/panel` | argument dla jednego skryptu; samo `path=/panel` trafi do wszystkich |
| `--script-args-file plik` | to samo z pliku, np. z hasłem |
| `--script-trace` | każdy wysłany i odebrany bajt |
| `--script-timeout 30s` | limit na jeden skrypt, domyślnie 2 minuty |

Skrypt wybrany z nazwy mówi więcej niż w zestawie domyślnym, jakby było `-v`.
Na przykład `--script ssl-cert` dodaje wystawcę, klucz i skróty certyfikatu.

---

## Co jest w zestawie

Pogrubione należą do domyślnych (`-sC`).

| Skrypt | Co mówi |
|---|---|
| **`home-assistant-info`** | sposoby logowania, brak konta właściciela, logowanie bez hasła |
| **`zigbee2mqtt-info`** | wersja, koordynator, liczba urządzeń i czy panel ma hasło; bez niego każdy uruchomi na serwerze własny kod |
| **`esphome-info`** | nazwa, płytka i wersja ESPHome; czy rozmowa jest szyfrowana |
| **`tasmota-info`** | nazwa, wersja, broker MQTT i czy ustawiono hasło |
| **`shelly-info`** | model, wersja i czy ustawiono hasło |
| **`wled-info`** | nazwa, wersja i liczba diod sterownika taśm LED, który hasła nie zna |
| **`dns-service-discovery`** | co urządzenie ogłasza przez mDNS; stąd wersja Home Assistanta |
| **`upnp-info`** | nazwa, producent i model routera, telewizora, głośnika |
| `mqtt-subscribe` | tematy brokera MQTT i ostatnie wartości |
| **`http-title`** | tytuł strony i dokąd przekierowuje |
| **`http-methods`** | niebezpieczne metody HTTP, np. PUT i TRACE |
| **`http-robots.txt`** | ścieżki ukryte przed wyszukiwarkami |
| **`http-auth`** | jak strona każe się zalogować |
| **`http-cookie-flags`** | ciasteczka sesji bez `HttpOnly` i `Secure` |
| **`http-generator`** | WordPress, Joomla, Hugo… |
| `http-headers` | wszystkie nagłówki odpowiedzi |
| **`ssl-cert`** | certyfikat: dla kogo i do kiedy; także SMTP, IMAP, POP3, FTP, PostgreSQL i RDP |
| `ssl-enum-ciphers` | wersje TLS i szyfry z ocenami od A do F; tam, gdzie `ssl-cert` |
| **`tls-alpn`** | protokoły wewnątrz TLS: `h2`, `http/1.1`, `mqtt` |
| **`ssh-hostkey`** | odciski kluczy SSH |
| **`ftp-anon`** | czy FTP wpuszcza każdego i co wtedy widać |
| **`smtp-commands`** | rozszerzenia serwera poczty |
| **`vnc-info`** | czy pulpit VNC wymaga hasła |
| `redis-info` | wersja i klienci Redisa, jeśli wpuszcza bez hasła |
| `modbus-discover` | sterowniki, falowniki i liczniki energii na porcie 502: numer, model, wersja |
| **`smb2-security-mode`** | czy Windows albo Samba wymaga podpisywania |
| **`smb2-time`** | zegar serwera plików |
| **`rdp-ntlm-info`** | nazwa, domena, wersja i zegar Windowsa z pulpitu zdalnego |
| **`nbstat`** | nazwa komputera, grupa robocza i MAC z NetBIOS-u |
| **`snmp-sysdescr`** | opis i czas pracy, jeśli SNMP zna słowo `public` |
| **`snmp-interfaces`** | karty sieciowe z adresami, prędkością i ruchem, też przez SNMP |
| **`snmp-info`** | producent i czas od restartu z SNMP v3, bez hasła |
| **`dns-recursion`** | czy DNS odpowiada na dowolne pytania |
| `banner` | pierwsze słowa usługi, która przedstawia się sama |

Skrypt, który rozpozna usługę, poprawia też kolumnę SERVICE, a razem z `-sV` także
VERSION. Stąd na początku tej strony `esphome` i `http`. Same numery portów mówią
`x11` i `polipo`.

Sześć pierwszych nie ma odpowiednika w nmapie. `home-assistant-info`,
`esphome-info` i `zigbee2mqtt-info` są sprawdzone na prawdziwych programach,
ten ostatni w czterech wydaniach od 1.18 do 2.15, z udawanym radiem.
`shelly-info`, `tasmota-info` i `wled-info` powstały według opisów protokołu
i bibliotek, które z tymi urządzeniami rozmawiają, bez urządzenia pod ręką.
Gdyby coś się nie zgadzało, całą rozmowę pokaże `--script-trace`.

---

## Własny skrypt, krok po kroku

Załóżmy, że stacja pogodowa na ESP32 ma na porcie 5080 stronę WWW, a pod adresem
`/api/state` podaje:

```json
{"version": "2.1", "temperature": 21.5, "humidity": 48, "password": false}
```

**1. Zapisz skrypt** w pliku `stacja-pogody.py`. Nazwa pliku to nazwa skryptu.

```python
"""
Stacja pogody na ESP32: pomiary i czy ustawiono hasło.
"""

from pynmap.scripting import port_or_service

CATEGORIES = ("discovery", "safe")

portrule = port_or_service(5080)


async def action(host, port, net):
    state = (await net.http_get("/api/state")).json()
    if not isinstance(state, dict) or "temperature" not in state:
        return None                                  # to nie nasza stacja
    return {
        "Firmware": state.get("version"),
        "Temperature": f"{state['temperature']} °C",
        "WARNING": None if state.get("password") else "No password set",
    }
```

**2. Uruchom:**

```
$ python3 -m pynmap -sT -p 5080 --script stacja-pogody.py 192.168.1.50
PORT     STATE SERVICE
5080/tcp open  onscreen
| stacja-pogody: 
|   Firmware: 2.1
|   Temperature: 21.5 °C
|_  WARNING: No password set
```

W `-oX` i `-oJ` te same dane mają osobne pola, więc łatwo je odczytać programem.

**3. Gdy coś nie działa**, `--script-trace` pokazuje całą rozmowę z urządzeniem,
a `-d` ślad stosu po błędzie:

```
|_stacja-pogody: BŁĄD w skrypcie: KeyError: 'temp' (więcej: -d)
```

### Bez HTTP

Urządzenie, które po połączeniu mówi `CZUJNIK v1.4 sypialnia`, a na `STAN`
odpowiada kilkoma wierszami zakończonymi kropką:

```python
"""
Pomiary z czujnika na ESP32 (port 5000).
"""

from pynmap.scripting import port_or_service

CATEGORIES = ("discovery", "safe")

portrule = port_or_service(5000)


async def action(host, port, net):
    async with net.connect() as connection:
        greeting = await connection.read_line()             # CZUJNIK v1.4 sypialnia
        if not greeting.startswith(b"CZUJNIK"):
            return None
        await connection.send("STAN\r\n")
        answer = await connection.read_until(b"\r\n.\r\n")
    lines = answer.decode().split("\r\n")
    return dict(line.split("=", 1) for line in lines if "=" in line)
```

Jedno pytanie i jedna odpowiedź, na przykład przez UDP, mieszczą się w wierszu:
`answer = await net.ask(b"INFO")`. Zgubiony datagram zostanie wysłany ponownie.

---

## Z czego składa się skrypt

| Nazwa | Znaczenie |
|---|---|
| `portrule` | na których portach uruchomić: `port_or_service(numery, usługi, "udp")`, gotowe `http` i `tls` albo własna funkcja `(host, port)` |
| `hostrule` | zamiast `portrule`: raz na hosta, funkcja `(host)` |
| `action(host, port, net)` | właściwa praca |
| `CATEGORIES` | `default`, `safe`, `discovery`, `auth`, `vuln`, `intrusive` albo własne |
| opis na początku pliku | pokazuje go `--script-help` |

| W `action` | |
|---|---|
| `host.ip`, `host.name`, `host.mac`, `host.port(22)` | badany host; `port()` zwraca otwarty port albo `None` |
| `port.number`, `port.service`, `port.product`, `port.version` | badany port |
| `net.http_get(ścieżka)` | strona: `.status`, `.header(nazwa)`, `.text`, `.json()` |
| `net.http_request(metoda, ścieżka, nagłówki, treść)` | dowolne zapytanie HTTP |
| `net.connect()` | połączenie: `send`, `receive`, `read_line`, `read_until`, `read_exactly` |
| `net.ask(pytanie)` | wyślij i odbierz jedną odpowiedź |
| `net.identify_app("Stacja", "2.1")` | jaki program stoi za stroną WWW: do kolumn SERVICE i VERSION, do `-oX`, `-oG` i `-oJ` |
| `net.identify("mqtt", version="5.0")` | to samo, gdy usługa nie jest stroną WWW |
| `net.arg("nazwa", domyślnie)` | wartość z `--script-args`; `net.seconds(...)`, gdy to czas, np. `30s` |
| `pick(dane, "wifi", "ssid")` | wartość z zagnieżdżonego JSON-a albo `None`, gdy czegoś brakuje; z `pynmap.scripting`, jak reguły |

- Wynikiem może być tekst, słownik, lista albo para `(dane, tekst)`, gdy w tabeli ma być
  co innego niż w `-oX`. `None` znaczy „nic ciekawego" i nic nie wypisuje.
- Ciszy, odmowy i zerwanego połączenia nie trzeba obsługiwać: skrypt po prostu
  się kończy.
- TLS włącza się sam na znanych portach i tam, gdzie wykryło go `-sV`.
- `net.http_get` pamięta strony, więc dziesięć skryptów pyta serwer o `/` raz.
- `action` może też być zwykłą funkcją, bez `async`. Dostaje wtedy własny wątek
  i łączy się po swojemu, na przykład przez `urllib` albo `paho-mqtt`.

Wbudowane skrypty (`pynmap/scripts/`) to dobre wzory: większość ma mniej niż 70
wierszy.

---

## Zanim uruchomisz cudzy skrypt

**Przeczytaj go.** Skrypt to zwykły program: może czytać Twoje pliki i wysłać je,
dokąd chce. Nie ma tu żadnej piaskownicy, tak samo jak w nmapie. Wystarczy go
wybrać, nawet z `--script-help`, żeby jego kod się wykonał.

## Zanim zapytasz

- **To widać.** Każdy skrypt zostawia ślad w dzienniku serwera, a `ftp-anon`
  naprawdę się loguje.
- **Nic nie zmieniamy.** Wbudowane skrypty czytają, a przez HTTP wysyłają tylko
  GET, HEAD i OPTIONS. nmap w `http-methods` próbuje też POST.
- **`ssl-enum-ciphers` to 20–40 połączeń**, jedno po drugim. Serwer sam nie powie, jakie
  zna szyfry, więc trzeba je po kolei skreślać z listy, aż odmówi.
- **OpenSSH się broni.** Od wersji 9.8 po kilkunastu połączeniach bez logowania
  blokuje adres na kilkanaście sekund. Po kilku skanach pod rząd `ssh-hostkey` może
  więc nic nie pokazać. Odczekaj minutę.
- **Małe urządzenia.** Do jednego serwera WWW idą najwyżej dwa zapytania naraz, bo
  ESP8266 obsługuje ledwie kilka połączeń.
- **`mqtt-subscribe`** słucha wszystkich tematów przez 5 sekund. U siebie to
  najszybszy sposób, żeby się przekonać, co widzi gość podłączony do Wi-Fi.

---

## Różnice względem nmapa

28 skryptów ma w nmapie odpowiednik o tej samej nazwie i daje ten sam wynik, co do
znaku. Pilnuje tego `ci/nmap_diff.py`: porównuje tekst i dane z `-oX` z nmapem 7.98
na serwerze, który mówi 17 protokołami. Starszy nmap układa inaczej wyniki czterech
z nich (`ssl-cert`, `smb2-security-mode`, `dns-service-discovery`, `upnp-info`).

Świadome różnice:

- Skrypty są w Pythonie. Tych z nmapa (Lua, `.nse`) nie da się tu uruchomić, a jest
  ich ponad 600.
- `ssh-hostkey` rozmawia też z OpenSSH 10 i serwerami, które zostawiły tylko
  algorytmy postkwantowe. nmap 7.98 dostaje od nich odmowę.
  `ssh-hostkey.format=sha256` daje zapis znany ze współczesnego klienta SSH.
- `ssl-cert` umie zapytać pulpit zdalny (RDP), a z rozszerzeń certyfikatu pokazuje
  tylko nazwy, dla których go wydano.
- `ssl-enum-ciphers` mówi, gdy serwer w połowie pytań zamilkł i lista może być niepełna.
  Pokazuje też serwery z szyframi SRP albo GOST, przy których nmap 7.98 nie wypisuje nic.
  Słaby klucz eksportowy to u nas `rsa 512`, a w nmapie `rsa 64`, bo liczy go w bajtach.
- `snmp-interfaces` wypisuje wszystkie adresy karty, a nmap tylko ostatni. Zna też prędkości
  powyżej 4,29 Gb/s: port 10 Gb/s ma w nmapie `Speed: 4 Gbps`, bo więcej nie mieści się
  w polu, o które pyta. Na switchu z 1317 portami kończy w sekundę zamiast po minucie.
  Inne słowo niż `public` podaje się jak w nmapie: `creds.snmp=:słowo`.
- `redis-info` rozpoznaje Valkeya, następcę Redisa. nmap bierze go za Redisa 7.2.4, bo taką
  wersję Valkey podaje dla zgodności.
- `modbus-discover` znajduje urządzenie za bramą, także gdy nie ma numeru 1. nmap kończy
  na odpowiedzi „pod tym numerem nikogo nie ma”. Gdy urządzenie milczy, wszystkie numery
  sprawdza w półtorej minuty zamiast w dwanaście minut. Zna też numery 0, 247 i 255.
- `http-title` zamienia `&oacute;` na „ó", a polskie litery zostają literami. nmap
  pisze zamiast nich `\xC4\x85`.
- `http-cookie-flags` zna też `connect.sid`, ciasteczko aplikacji w Node.js.
- `dns-service-discovery` pokazuje każde urządzenie; nmap z kilku usług tego samego
  rodzaju zostawia jedną.
- `and` wiąże mocniej niż `or`, jak w Pythonie. nmap czyta `a and b or c` jako
  `a and (b or c)`, więc przy mieszaniu obu pisz nawiasy.
- Skrypt przerwany przez limit czasu mówi o tym. nmap domyślnie nie ma limitu,
  a o przerwanym milczy.
- `--script-updatedb` jest niepotrzebne: katalog czytamy przy każdym uruchomieniu.
