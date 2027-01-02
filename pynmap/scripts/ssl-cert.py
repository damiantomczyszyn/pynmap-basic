"""
Certyfikat serwera TLS: dla kogo, od kiedy i do kiedy.

Działa też tam, gdzie rozmowa zaczyna się otwartym tekstem i dopiero potem przechodzi
na TLS: SMTP, IMAP, POP3, FTP, PostgreSQL i pulpit zdalny (RDP). Z -v albo wybrany
z nazwy pokazuje więcej: wystawcę, klucz i skróty.
"""

from pynmap.certificates import parse_certificate
from pynmap.starttls import can_encrypt, encrypted_connection

CATEGORIES = ("default", "discovery", "safe")

portrule = can_encrypt


async def action(host, port, net):
    async with encrypted_connection(net) as connection:
        certificate = parse_certificate(connection.certificate)
    return data(certificate), text(certificate, net.verbose)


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
        lines += [f"MD5:     {grouped(certificate.digest('md5'))}",
                  f"SHA-1:   {grouped(certificate.digest('sha1'))}",
                  f"SHA-256: {grouped(certificate.digest('sha256'))}"]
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
        "sha256": certificate.digest("sha256"),
        "pem": certificate.pem,
    }


def moment(time):
    return time.strftime("%Y-%m-%dT%H:%M:%S") if time else "unknown"


def grouped(digest):
    return " ".join(digest[n:n + 4] for n in range(0, len(digest), 4))
