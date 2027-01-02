"""
Szyfry TLS: co mówi ich nazwa i na jaką ocenę zasługują.

TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 czyta się tak: klucz uzgodniony przez ECDHE, serwer
potwierdzony podpisem RSA, dane zaszyfrowane AES-em ze 128-bitowym kluczem w trybie CBC,
a SHA-256 pilnuje, żeby nikt ich po drodze nie podmienił.

Oceny od A do F liczy się według "SSL Server Rating Guide" z SSL Labs: wymiana klucza waży
30%, szyfr 40%, a wersja protokołu 30%. Wersję pomijamy, jak nmap, bo w wyniku widać ją osobno.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .certificates import Certificate, parse_certificate
from .links import NoAnswer
from .tls_hello import SSL3, TLS13, Reader, ServerHello

CIPHER_LIST = Path(__file__).with_name("tls-ciphers")

UNKNOWN = "unknown"
_GRADES = (("A", 80), ("B", 65), ("C", 50), ("D", 35), ("E", 20), ("F", 0))

_BROKEN_OR_SHORT = re.compile("3?DES|RC[24]")      # klucz poniżej 128 bitów albo złamany RC4
_LONG_KEY = re.compile("(AES|ARIA|CAMELLIA|AEGIS)_256|CHACHA20|28147|KUZNYECHIK|MAGMA")
_SMALL_BLOCK = re.compile("3?DES(40)?|RC2|IDEA")   # blok 64-bitowy

# Krzywe i gotowe grupy z rejestru IANA "TLS Supported Groups". Siłę widać po liczbie w nazwie.
# x25519 i x448 mają nazwy z projektu standardu, bo tak wypisuje je nmap.
_NUMBERED_FROM_1 = """
sect163k1 sect163r1 sect163r2 sect193r1 sect193r2 sect233k1 sect233r1 sect239k1 sect283k1 sect283r1
sect409k1 sect409r1 sect571k1 sect571r1 secp160k1 secp160r1 secp160r2 secp192k1 secp192r1 secp224k1
secp224r1 secp256k1 secp256r1 secp384r1 secp521r1 brainpoolP256r1 brainpoolP384r1 brainpoolP512r1
ecdh_x25519 ecdh_x448 brainpoolP256r1tls13 brainpoolP384r1tls13 brainpoolP512r1tls13
GC256A GC256B GC256C GC256D GC512A GC512B GC512C curveSM2
"""
_GROUPS = dict(enumerate(_NUMBERED_FROM_1.split(), 1)) | {
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144",
    0x0104: "ffdhe8192", 0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00", 0x639A: "SecP256r1Kyber768Draft00",
}
_CURVE_BITS = {"ecdh_x25519": 256, "curveSM2": 256, "X25519MLKEM768": 256, "X25519Kyber768Draft00": 256,
               "MLKEM512": 256, "MLKEM768": 384, "MLKEM1024": 512}
# Krzywa i klucz RSA, które równie trudno złamać (NIST SP 800-57)
_AS_HARD_AS_RSA = ((512, 15360), (384, 7680), (256, 3072), (224, 2048), (192, 1536), (160, 1024))


@dataclass(frozen=True)
class Cipher:
    code: int
    name: str
    tls13: bool = False

    @property
    def exchange(self) -> str:
        """Uzgadnianie klucza i podpis: "ECDHE_RSA", "RSA_EXPORT", "DH_anon"."""
        return self.name.partition("_WITH_")[0].partition("_")[2]

    @property
    def encryption(self) -> str:
        """Szyfr, tryb i skrót: "AES_128_CBC_SHA256"."""
        return self.name.partition("_WITH_")[2]

    @property
    def anonymous(self) -> bool:
        """Serwer niczym nie potwierdza, że to on."""
        return "anon" in self.exchange or self.exchange == "NULL"

    @property
    def export(self) -> bool:
        return "EXPORT" in self.exchange

    @property
    def forward_secrecy(self) -> bool:
        """Kto zdobędzie klucz serwera, i tak nie odczyta rozmów nagranych wcześniej."""
        return self.tls13 or not {"DHE", "ECDHE", "SRP"}.isdisjoint(self.exchange.split("_"))


@lru_cache(maxsize=1)
def known_ciphers() -> dict[int, Cipher]:
    """Szyfry z pliku tls-ciphers, w jego kolejności."""
    lines = (line.partition("#")[0].split() for line in CIPHER_LIST.read_text("utf-8").splitlines())
    ciphers = [Cipher(int(line[0], 16), line[1], "1.3" in line) for line in lines if line]
    return {cipher.code: cipher for cipher in ciphers}


@dataclass(frozen=True)
class Key:
    """Klucz, na którym opiera się bezpieczeństwo rozmowy."""

    name: str                       # "rsa 2048", "dh 1024", "secp256r1"
    bits: int | None                # jak długi klucz RSA byłby równie mocny; None = nie wiadomo


@dataclass(frozen=True)
class Accepted:
    """Szyfr, na który zgodził się serwer, i to, co przy okazji pokazał."""

    version: int
    cipher: Cipher
    compressor: int
    key: Key | None                 # None, gdy z odpowiedzi nie da się go poznać
    certificate: Certificate | None

    @classmethod
    def of(cls, answer: ServerHello) -> Accepted:
        cipher = known_ciphers()[answer.cipher]
        try:
            certificate = parse_certificate(answer.certificate) if answer.certificate else None
        except NoAnswer:
            certificate = None
        return cls(answer.version, cipher, answer.compressor,
                   _exchanged_key(cipher, answer, certificate), certificate)

    @property
    def strength(self) -> str:
        """Ocena od A do F albo "unknown"."""
        if self.cipher.anonymous or self._weak_signature:
            return "F"
        if not (self.cipher.export or (self.key and self.key.bits is not None)):
            return UNKNOWN
        exchange, encryption = self._exchange_score(), self._encryption_score()
        if not (exchange and encryption):
            return "F"
        total = (30 * exchange + 40 * encryption) / 70
        return next(grade for grade, least in _GRADES if total >= least)

    def _exchange_score(self) -> int:
        """Ile procent dostaje wymiana klucza."""
        if self.cipher.export:
            return 40
        steps = (1, 0), (512, 20), (1024, 40), (2048, 80), (4096, 90)
        return next((score for too_few, score in steps if self.key.bits < too_few), 100)

    def _encryption_score(self) -> int:
        """Ile procent dostaje szyfr."""
        encryption = self.cipher.encryption
        if encryption.startswith("NULL"):
            return 0
        if _BROKEN_OR_SHORT.match(encryption):
            return 20
        return 100 if _LONG_KEY.match(encryption) else 80

    @property
    def _weak_signature(self) -> str | None:
        """Skrót, który da się podrobić, a razem z nim certyfikat. W TLS 1.3 go nie widać."""
        signature = self.certificate.signature.upper() if self.certificate else ""
        return next((digest for digest in ("MD5", "SHA1") if digest in signature), None)

    @property
    def warnings(self) -> set[str]:
        encryption, found = self.cipher.encryption, set()
        if block := _SMALL_BLOCK.match(encryption):
            found.add(f"64-bit block cipher {block[0]} vulnerable to SWEET32 attack")
        if self.cipher.anonymous:
            found.add("Anonymous key exchange, score capped at F")
        if encryption.startswith("RC4"):
            found.add("Broken cipher RC4 is deprecated by RFC 7465")
        if self.version == SSL3 and "_CBC" in encryption:
            found.add("CBC-mode cipher in SSLv3 (CVE-2014-3566)")
        if encryption.endswith("MD5"):
            found.add("Ciphersuite uses MD5 for message integrity")
        if self.cipher.export:
            found.add("Export key exchange")
        if self._weak_signature:
            found.add(f"Insecure certificate signature ({self._weak_signature}), score capped at F")
        if self._weaker_than_certificate():
            found.add(f"Key exchange ({self.key.name}) of lower strength than certificate key")
        return found

    def _weaker_than_certificate(self) -> bool:
        if not (self.certificate and self.key and self.key.bits is not None):
            return False
        if self._weak_signature:                # taki certyfikat niczego już nie chroni
            return False
        public = self.certificate.public_key
        bits = public.bits if public.type in ("rsa", "dsa") else _as_hard_as_rsa(public.bits)
        return self.key.bits < bits


# ---------------------------------------------------------------------------
# Klucz, którym serwer uzgadnia szyfrowanie
# ---------------------------------------------------------------------------


def _exchanged_key(
    cipher: Cipher, answer: ServerHello, certificate: Certificate | None
) -> Key | None:
    if answer.version == TLS13:
        return None if answer.group is None else _group(answer.group)
    parts, fields = cipher.exchange.split("_"), Reader(answer.key_exchange)
    kind, anonymous = parts[0], "anon" in parts
    try:
        if "PSK" in parts and fields.rest:
            fields.vector(2)                            # podpowiedź, o które hasło chodzi
        if "ECDHE" in parts or (kind == "ECDH" and anonymous):
            named = fields.number(1) == 3               # inaczej krzywa opisana wzorem
            return _group(fields.number(2)) if named else None
        if "DHE" in parts or (kind == "DH" and anonymous):
            return _with_size("dh", fields.vector(2))
        if cipher.export and kind == "RSA" and fields.rest:     # słabszy klucz na tę rozmowę
            return _with_size("rsa", fields.vector(2))
    except NoAnswer:
        return None
    # Zostały wymiany kluczem z certyfikatu. Przy PSK, KRB5, SRP i GOST nie ma czego oceniać.
    public = certificate.public_key if certificate else None
    if public and (kind, public.type) == ("RSA", "rsa"):
        return Key(f"rsa {public.bits}", public.bits)
    if public and (kind, public.type) == ("ECDH", "ec") and public.curve:
        return Key(public.curve, _as_hard_as_rsa(public.bits) or None)
    return None


def _with_size(kind: str, number: bytes) -> Key:
    bits = 8 * len(number.lstrip(b"\0"))                # w pełnych bajtach, jak nmap
    return Key(f"{kind} {bits}", bits)


def _group(number: int) -> Key:
    name = _GROUPS.get(number)
    if name is None:
        return Key(f"group {number}", None)
    bits = _CURVE_BITS.get(name) or int(re.search(r"\d{3,}", name)[0])
    return Key(name, bits if name.startswith("ffdhe") else _as_hard_as_rsa(bits))


def _as_hard_as_rsa(curve_bits: int) -> int:
    return next((rsa for curve, rsa in _AS_HARD_AS_RSA if curve_bits >= curve), 0)
