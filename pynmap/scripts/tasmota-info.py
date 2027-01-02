"""
Tasmota: nazwa, wersja, układ, broker MQTT i czy ustawiono hasło.

Bez hasła (WebPassword) każdy w tej samej sieci może zapytać o stan i wydać dowolne
polecenie. Z hasłem widać tylko wersję i układ.
"""

from pynmap.scripting import http, pick
from pynmap.vendors import pretty_mac

CATEGORIES = ("default", "discovery", "safe")

portrule = http


async def action(host, port, net):
    page = await net.http_get("/")
    # Strona z hasłem to samo 401, bez słowa o tym, co to za urządzenie
    if page.status != 401 and "tasmota" not in f"{page.headers} {page.text}".lower():
        return None                              # innych serwerów WWW o nic nie pytamy
    answer = await net.http_get("/cm?cmnd=Status%200")
    status = answer.json()
    if "Need user=" in str(pick(status, "WARNING")):
        net.identify_app("Tasmota")
        return {"Firmware": answer.header("Server"), "Password": "required"}
    version, hardware = pick(status, "StatusFWR", "Version"), pick(status, "StatusFWR", "Hardware")
    if version is None:
        return None
    net.identify_app("Tasmota", str(version).partition("(")[0], hardware)
    name = pick(status, "Status", "DeviceName") or pick(status, "Status", "FriendlyName")
    if isinstance(name, list):                   # po jednej na przekaźnik
        name = name[0] if name else None
    broker = pick(status, "StatusMQT", "MqttHost")
    return {
        "Name": name,
        "Firmware": version,
        "Hardware": hardware,
        "MAC address": pretty_mac(pick(status, "StatusNET", "Mac")),
        "MQTT server": f"{broker}:{pick(status, 'StatusMQT', 'MqttPort')}" if broker else None,
        "MQTT topic": pick(status, "Status", "Topic"),
        "WARNING": "No password: anyone on the network can control this device",
    }
