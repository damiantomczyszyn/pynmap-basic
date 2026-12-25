"""
Certyfikat serwera TLS: dla kogo, od kiedy i do kiedy.

Działa też tam, gdzie rozmowa zaczyna się otwartym tekstem i dopiero potem przechodzi
na TLS: SMTP, IMAP, POP3, FTP, PostgreSQL i pulpit zdalny (RDP). Z -v albo wybrany
z nazwy pokazuje więcej: wystawcę, klucz i skróty.
"""

from pynmap.certificates import parse_certificate
from pynmap.scripting import port_or_service, tls

CATEGORIES = ("default", "discovery", "safe")

# usługa: (przywitanie, prośba o szyfrowanie, początek zgody)
STARTTLS = {
    "smtp": (b"EHLO pynmap\r\n", b"STARTTLS\r\n", b"220"),
    "imap": (b"", b"a1 STARTTLS\r\n", b"a1 OK"),
    "pop3": (b"", b"STLS\r\n", b"+OK"),
    "ftp": (b"", b"AUTH TLS\r\n", b"234"),
}
# To samo w protokołach binarnych: (prośba, długość odpowiedzi, który bajt i co oznacza zgodę)
BINARY = {
    "postgresql": ("0000000804d2162f", 1, 0, ord("S")),
    "ms-wbt-server": ("030000130ee000000000000100080003000000", 19, 11, 2),
}
PORTS = {21: "ftp", 25: "smtp", 110: "pop3", 143: "imap", 587: "smtp", 3389: "ms-wbt-server",
         5432: "postgresql"}

starttls = port_or_service(PORTS, [*STARTTLS, *BINARY, "submission"])


def portrule(host, port):
    return tls(host, port) or starttls(host, port)


async def action(host, port, net):
    encrypted = tls(host, port)
    async with net.connect(encrypted=encrypted) as connection:
        if not encrypted:
            known = port.service in STARTTLS or port.service in BINARY
            service = port.service if known else PORTS.get(port.number, "smtp")
            ask = ask_in_text if service in STARTTLS else ask_in_binary
            if not await ask(connection, service):
                return None
            await connection.start_tls()
        certificate = parse_certificate(connection.certificate)
    return data(certificate), text(certificate, net.verbose)


async def ask_in_binary(connection, service):
    question, size, position, consent = BINARY[service]
    await connection.send(bytes.fromhex(question))
    return (await connection.read_exactly(size))[position] == consent


async def ask_in_text(connection, service):
    hello, question, consent = STARTTLS[service]
    await reply(connection)                              # powitanie serwera
    if hello:
        await connection.send(hello)
        await reply(connection)
    await connection.send(question)
    return (await reply(connection)).startswith(consent)


async def reply(connection):
    """Ostatni wiersz odpowiedzi. Wcześniejsze poznaje się po kresce ("250-") albo gwiazdce."""
    line = await connection.read_line()
    while line[3:4] == b"-" or line.startswith(b"* CAPABILITY"):
        line = await connection.read_line()
    return line


SHORT = ("commonName", "organizationName", "stateOrProvinceName", "countryName")


def describe(name, verbose):
    known = dict(name)
    fields = [field for field in SHORT if field in known]
    if verbose > 1:
        fields += [field for field in known if field not in SHORT]
    return "/".join(f"{field}={known[field]}" for field in fields)


def text(certificate, verbose):
    lines = [f"Subject: {describe(certificate.subject, verbose)}"]
    if certificate.alt_names:
        lines.append(f"Subject Alternative Name: {', '.join(certificate.alt_names)}")
    if verbose:
        lines += [
            f"Issuer: {describe(certificate.issuer, verbose)}",
            f"Public Key type: {certificate.public_key.type}",
            f"Public Key bits: {certificate.public_key.bits}",
            f"Signature Algorithm: {certificate.signature}",
        ]
    lines += [f"Not valid before: {moment(certificate.not_before)}",
              f"Not valid after:  {moment(certificate.not_after)}"]
    if verbose:
        lines += [f"MD5:   {grouped(certificate.digest('md5'))}",
                  f"SHA-1: {grouped(certificate.digest('sha1'))}"]
    if verbose > 1:
        lines.append(certificate.pem)
    return "\n".join(lines)


def data(certificate):
    key = certificate.public_key
    return {
        "subject": dict(certificate.subject),
        "issuer": dict(certificate.issuer),
        "pubkey": {
            "type": key.type, "bits": key.bits, "curve": key.curve,
            "modulus": key.modulus and f"{key.modulus:X}", "exponent": key.exponent,
        },
        "extensions": [{"name": "X509v3 Subject Alternative Name",
                        "value": ", ".join(certificate.alt_names)}] if certificate.alt_names else None,
        "sig_algo": certificate.signature,
        "validity": {"notBefore": moment(certificate.not_before),
                     "notAfter": moment(certificate.not_after)},
        "md5": certificate.digest("md5"),
        "sha1": certificate.digest("sha1"),
        "pem": certificate.pem,
    }


def moment(time):
    return time.strftime("%Y-%m-%dT%H:%M:%S") if time else "unknown"


def grouped(digest):
    return ":".join(digest[n:n + 4] for n in range(0, len(digest), 4))
