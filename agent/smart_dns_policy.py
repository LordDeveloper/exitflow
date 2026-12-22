"""Domain policy and ClientHello inspection shared by Smart DNS and its TLS relay."""

import re
import time
from collections import OrderedDict
from struct import unpack_from


# Keep rules specific to identity and account services. Suffix entries need a
# separate review because they can capture downloads and unrelated services.
IDENTITY_DOMAINS = frozenset({
    "login.live.com",
    "user.auth.xboxlive.com",
    "xsts.auth.xboxlive.com",
    "title.auth.xboxlive.com",
    "auth.api.sonyentertainmentnetwork.com",
    "id.sonyentertainmentnetwork.com",
    "accounts.ea.com",
    "signin.ea.com",
    "login.steampowered.com",
    "accounts.epicgames.com",
    "account-public-service-prod.ol.epicgames.com",
    "account.ubisoft.com",
    "account.battle.net",
    "oauth.battle.net",
    "auth.riotgames.com",
    "account.riotgames.com",
    "signin.rockstargames.com",
})

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
MAX_CLIENT_HELLO = 65536
MAX_TLS_RECORD = 16384


def canonical_domain(value):
    """Return a canonical ASCII DNS name, or an empty string for invalid input."""
    name = value.removesuffix(".").lower()
    if not name or len(name) > 253 or not all(LABEL.fullmatch(label) for label in name.split(".")):
        return ""
    return name


class DomainPolicy:
    ttl = 30

    def __init__(self, rules=IDENTITY_DOMAINS):
        self.exact = set()
        self.suffixes = set()
        self.aliases = OrderedDict()
        for rule in rules:
            wildcard = rule.startswith("*.")
            domain = canonical_domain(rule[2:] if wildcard else rule)
            if not domain or "." not in domain:
                raise ValueError(f"Invalid Smart DNS rule: {rule!r}")
            (self.suffixes if wildcard else self.exact).add(domain)

    def allow_alias(self, name, target, ttl):
        domain = canonical_domain(name)
        target = self.explicit_target(target)
        if not domain or not target:
            return
        self.aliases.pop(domain, None)
        self.aliases[domain] = (target, time.monotonic() + min(self.ttl, max(1, ttl)))
        if len(self.aliases) > 1024:
            self.aliases.popitem(last=False)

    def explicit_target(self, name):
        domain = canonical_domain(name)
        if domain in self.exact or any(domain.endswith("." + suffix) for suffix in self.suffixes):
            return domain
        return ""

    def target(self, name):
        domain = canonical_domain(name)
        target, expires = self.aliases.get(domain, ("", 0))
        return self.explicit_target(domain) or (target if expires > time.monotonic() else "")

    def protects(self, name):
        return bool(self.target(name))


def _vector(data, offset, width):
    if offset + width > len(data):
        raise ValueError("Truncated ClientHello vector")
    length = int.from_bytes(data[offset:offset + width], "big")
    start = offset + width
    end = start + length
    if end > len(data):
        raise ValueError("Truncated ClientHello vector")
    return data[start:end], end


def client_hello_name(hello):
    """Extract the single host_name entry from a TLS ClientHello body."""
    if len(hello) < 34:
        raise ValueError("Truncated ClientHello")
    _, offset = _vector(hello, 34, 1)  # Legacy session ID
    ciphers, offset = _vector(hello, offset, 2)
    compression, offset = _vector(hello, offset, 1)
    if not ciphers or len(ciphers) % 2 or not compression:
        raise ValueError("Invalid ClientHello")
    extensions, end = _vector(hello, offset, 2)
    if end != len(hello):
        raise ValueError("Unexpected data after ClientHello extensions")

    name = ""
    seen = set()
    offset = 0
    while offset < len(extensions):
        if offset + 4 > len(extensions):
            raise ValueError("Truncated ClientHello extension")
        kind = unpack_from("!H", extensions, offset)[0]
        payload, offset = _vector(extensions, offset + 2, 2)
        if kind in seen:
            raise ValueError("Duplicate ClientHello extension")
        seen.add(kind)
        if kind == 0:
            names, end = _vector(payload, 0, 2)
            if end != len(payload) or not names or names[0] != 0:
                raise ValueError("Invalid TLS server name")
            hostname, end = _vector(names, 1, 2)
            if end != len(names):
                raise ValueError("Ambiguous TLS server name")
            name = canonical_domain(hostname.decode("ascii"))
    if not name:
        raise ValueError("Missing or invalid TLS server name")
    return name


async def read_client_hello(reader):
    """Read the initial TLS records and return the hostname and untouched bytes."""
    records = bytearray()
    handshake = bytearray()
    body_length = None
    while body_length is None or len(handshake) < body_length + 4:
        header = await reader.readexactly(5)
        record_length = int.from_bytes(header[3:5], "big")
        if header[0] != 22 or header[1] != 3 or not 1 <= record_length <= MAX_TLS_RECORD:
            raise ValueError("Expected a TLS handshake record")
        if len(records) + len(header) + record_length > MAX_CLIENT_HELLO:
            raise ValueError("ClientHello exceeds inspection limit")
        record = await reader.readexactly(record_length)
        records.extend(header)
        records.extend(record)
        handshake.extend(record)
        if body_length is None and len(handshake) >= 4:
            if handshake[0] != 1:
                raise ValueError("Expected a TLS ClientHello")
            body_length = int.from_bytes(handshake[1:4], "big")
            if body_length > MAX_CLIENT_HELLO - 4:
                raise ValueError("ClientHello exceeds inspection limit")
    return client_hello_name(handshake[4:4 + body_length]), bytes(records)
