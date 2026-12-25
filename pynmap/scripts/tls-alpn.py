"""
Protokoły, które serwer proponuje wewnątrz TLS: h2, http/1.1, mqtt.

Podczas uzgadniania szyfrowania klient podaje listę, a serwer wybiera jeden (ALPN).
Pytamy ponownie, już bez wybranego, aż nic nie zostanie.
"""

from pynmap.scripting import NoAnswer
from pynmap.starttls import can_encrypt, encrypted_connection

CATEGORIES = ("default", "discovery", "safe")

portrule = can_encrypt

# Nazwy z rejestru IANA (TLS ALPN Protocol IDs) i jedna z gRPC
PROTOCOLS = [
    "h2", "http/1.1", "http/1.0", "http/0.9", "h3", "h2c", "spdy/3", "spdy/2", "spdy/1", "mqtt",
    "imap", "pop3", "managesieve", "ftp", "smb", "irc", "nntp", "nnsp", "xmpp-client", "xmpp-server",
    "sip/2", "coap", "co", "dot", "doq", "acme-tls/1", "stun.turn", "stun.nat-discovery", "webrtc",
    "c-webrtc", "ntske/1", "sunrpc", "postgresql", "tds/8.0", "radius/1.0", "radius/1.1", "dicom",
    "grpc-exp",
]


async def action(host, port, net):
    left, chosen = list(PROTOCOLS), []
    while left:
        try:
            async with encrypted_connection(net, left) as connection:
                protocol = connection.alpn
        except (NoAnswer, OSError):                      # „żaden mi nie pasuje” to też odpowiedź
            break
        if protocol not in left:
            break
        chosen.append(protocol)
        left.remove(protocol)
    return chosen
