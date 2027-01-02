"""
Karty sieciowe urządzenia z SNMP v1: adresy, prędkość i ruch.

Router pokaże tak wszystkie swoje sieci, także te, do których skaner nie sięga.
Argument: snmp-interfaces.community, domyślnie public.
"""

from pynmap import snmp
from pynmap.scripting import port_or_service
from pynmap.vendors import mac_vendor

CATEGORIES = ("default", "discovery", "safe")

portrule = port_or_service(161, "snmp", "udp")

# Kolumny ifTable, ifXTable i ipAddrTable (RFC 2863 i 4293)
NAME, TYPE, SPEED, MAC, STATUS, RECEIVED, SENT = (f"1.3.6.1.2.1.2.2.1.{n}" for n in (2, 3, 5, 6, 8, 10, 16))
MEGABITS = "1.3.6.1.2.1.31.1.1.1.15"
ADDRESS, OWNER, MASK = (f"1.3.6.1.2.1.4.20.1.{n}" for n in (1, 2, 3))

TOO_FAST = 0xFFFFFFFF                     # więcej w SPEED się nie mieści, resztę mówi MEGABITS

STATUSES = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent",
            7: "lowerLayerDown"}

# Te z rejestru IANAifType, które można jeszcze spotkać
COMMON_TYPES = """
    1 other, 6 ethernetCsmacd, 7 iso88023Csmacd, 9 iso88025TokenRing, 15 fddi, 18 ds1, 19 e1,
    20 basicISDN, 21 primaryISDN, 22 propPointToPointSerial, 23 ppp, 24 softwareLoopback, 28 slip,
    32 frameRelay, 33 rs232, 34 para, 37 atm, 39 sonet, 48 modem, 49 aal5, 53 propVirtual,
    54 propMultiplexor, 55 ieee80212, 56 fibreChannel, 62 fastEther, 63 isdn, 69 fastEtherFX,
    71 ieee80211, 94 adsl, 95 radsl, 96 sdsl, 97 vdsl, 101 voiceFXO, 102 voiceFXS, 103 voiceEncap,
    104 voiceOverIp, 108 pppMultilinkBundle, 117 gigabitEthernet, 127 docsCableMaclayer,
    128 docsCableDownstream, 129 docsCableUpstream, 131 tunnel, 134 atmSubInterface, 135 l2vlan,
    136 l3ipvlan, 142 ipForward, 144 ieee1394, 150 mplsTunnel, 157 propWirelessP2P, 160 usb,
    161 ieee8023adLag, 166 mpls, 169 shdsl, 188 radioMAC, 199 infiniband,
    205 docsCableUpstreamChannel, 209 bridge, 230 adsl2, 237 ieee80216WMAN, 238 adsl2plus,
    243 wwanPP, 244 wwanPP2, 246 ifPwType, 250 gpon, 251 vdsl2, 252 capwapDot11Profile,
    253 capwapDot11Bss, 254 capwapWtpVirtualRadio, 258 vmwareVirtualNic, 259 ieee802154,
    272 vmwareNicTeam, 279 gfast
"""
TYPES = {int(number): name for number, name in map(str.split, COMMON_TYPES.split(","))}


async def action(host, port, net):
    async with snmp.agent(net) as agent:
        cards = await agent.table(NAME, TYPE, SPEED, MAC, STATUS, RECEIVED, SENT, MEGABITS)
        if not cards:
            return None
        addresses = await agent.table(ADDRESS, OWNER, MASK)
    found = [describe(index[-1], row, addresses.values()) for index, row in cards.items()]
    shown = "".join(f"\n  {card['name']}" + "".join(f"\n    {line}" for line in lines(card)) for card in found)
    if agent.fell_silent:
        shown += "\n  some questions got no answer, this list may be incomplete"
    return found, shown


def describe(index, row, addresses):
    def value(column):
        return snmp.number(row[column]) if column in row else None

    mac = row[MAC].content if MAC in row else b""
    speed = value(SPEED)
    return {
        "name": (snmp.text(row[NAME]) if NAME in row else "") or f"Interface {index}",
        "index": index,
        "addresses": [
            {"address": dotted(known[ADDRESS]), "netmask": dotted(known[MASK]) if MASK in known else None}
            for known in addresses if {ADDRESS, OWNER} <= known.keys() and snmp.number(known[OWNER]) == index],
        "mac": (mac.hex(":") if len(mac) == 6 else "Unknown") if mac else None,
        "vendor": mac_vendor(mac.hex()) if len(mac) == 6 else None,
        "type": TYPES.get(value(TYPE), value(TYPE)),
        "speed": value(MEGABITS) * 1_000_000 if speed == TOO_FAST and value(MEGABITS) else speed,
        "status": STATUSES.get(value(STATUS)),
        "sent": value(SENT),
        "received": value(RECEIVED),
    }


def dotted(value):
    return ".".join(map(str, value.content))


def lines(card):
    for known in card["addresses"]:
        yield f"IP address: {known['address']}" + (f"  Netmask: {known['netmask']}" if known["netmask"] else "")
    if card["mac"]:
        yield f"MAC address: {card['mac']}" + (f" ({card['vendor'] or 'Unknown'})" if ":" in card["mac"] else "")
    if None not in (card["type"], card["speed"]):
        yield f"Type: {card['type']}  Speed: {scaled(card['speed'], 0)}bps"
    if card["status"]:
        yield f"Status: {card['status']}"
    if None not in (card["sent"], card["received"]):
        yield f"Traffic stats: {scaled(card['sent'], 2)}b sent, {scaled(card['received'], 2)}b received"


def scaled(amount, decimals):
    """1500000 -> "1.50 M"; zaokrąglenia jak w nmapie."""
    size, prefix = next(((size, prefix) for size, prefix in ((1e9, "G"), (1e6, "M")) if amount >= size), (1e3, "K"))
    return f"{amount / size:.{decimals}f} {prefix}"
