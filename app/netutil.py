import bisect
import ipaddress
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network
from typing import Literal

Network = IPv4Network | IPv6Network


@dataclass
class Warn:
    code: Literal["NORMALIZED", "COVERED_BY", "COVERS", "BROAD", "SPECIAL"]
    message: str


@dataclass
class Parsed:
    raw: str
    value: str | None
    network: Network | None
    status: Literal["ok", "invalid", "duplicate"]
    warnings: list[Warn] = field(default_factory=list)


def format_network(net: Network) -> str:
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


_MAPPED_PREFIX = 0xFFFF  # ::ffff:0:0/96 : 80 bits à 0, 16 bits à 1, puis l'IPv4


def unmap_network(net: Network) -> Network:
    """Réseau inclus dans ::ffff:0:0/96 -> réseau IPv4 équivalent (préfixe - 96) ; sinon
    inchangé. Calcul explicite, identique quelle que soit la version de Python."""
    if (net.version == 6 and net.prefixlen >= 96
            and int(net.network_address) >> 32 == _MAPPED_PREFIX):
        return IPv4Network((int(net.network_address) & 0xFFFFFFFF, net.prefixlen - 96))
    return net


def unmap_address(addr):
    """Adresse IPv4 mappée en IPv6 (::ffff:a.b.c.d) -> adresse IPv4 ; sinon inchangée."""
    if addr is not None and addr.version == 6 and int(addr) >> 32 == _MAPPED_PREFIX:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def normalize(raw: str) -> tuple[str, Network, bool]:
    stripped = raw.strip()
    if "%" in stripped:
        raise ValueError(f"identifiant de zone non autorisé : {stripped}")
    net = unmap_network(ipaddress.ip_network(stripped, strict=False))
    value = format_network(net)
    return value, net, value != stripped


def is_mapped_input(raw: str, net: Network) -> bool:
    """La saisie était-elle une forme IPv6 convertie en IPv4 par `normalize` ?"""
    return net.version == 4 and ":" in raw


def _special_and_broad(net: Network, warn_v4: int, warn_v6: int) -> list[Warn]:
    warns: list[Warn] = []
    value = format_network(net)
    special = (
        net.prefixlen == 0
        or net.is_loopback
        or net.is_multicast
        or net.is_link_local
        or net.is_reserved
        or net.is_unspecified
    )
    if special:
        warns.append(Warn("SPECIAL", f"{value} est une plage spéciale (défaut, loopback, multicast, link-local ou réservée)."))
    if net.prefixlen != 0 and net.prefixlen < (warn_v4 if net.version == 4 else warn_v6):
        warns.append(Warn("BROAD", f"{value} est un réseau très large (préfixe /{net.prefixlen})."))
    return warns


def _covered_by(value: str, other: Network) -> Warn:
    return Warn("COVERED_BY", f"{value} est déjà couvert par {format_network(other)}.")


def _covers(value: str, other: Network) -> Warn:
    return Warn("COVERS", f"{value} couvre l'entrée existante {format_network(other)}.")


def analyze(net: Network, existing: list[Network], warn_v4: int, warn_v6: int) -> list[Warn]:
    warns: list[Warn] = []
    value = format_network(net)
    for other in existing:
        if other.version != net.version or other == net:
            continue
        if net.subnet_of(other):
            warns.append(_covered_by(value, other))
        elif other.subnet_of(net):
            warns.append(_covers(value, other))
    return warns + _special_and_broad(net, warn_v4, warn_v6)


class CoverIndex:
    """Réseaux connus, indexés pour trouver sans balayage complet ceux qui couvrent un réseau
    (une recherche par longueur de préfixe présente) ou qu'il couvre (plage triée, bisect)."""

    def __init__(self, nets=()):
        # version -> préfixe -> {adresse >> (bits - préfixe)}
        self._by_prefix: dict[int, dict[int, set[int]]] = {4: {}, 6: {}}
        # version -> [(début, préfixe)] trié
        self._starts: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for n in nets:
            self.add(n)

    def add(self, net: Network) -> None:
        shift = net.max_prefixlen - net.prefixlen
        start = int(net.network_address)
        self._by_prefix[net.version].setdefault(net.prefixlen, set()).add(start >> shift)
        bisect.insort(self._starts[net.version], (start, net.prefixlen))

    def supernets(self, net: Network) -> list[Network]:
        """Réseaux connus qui contiennent strictement `net` (du plus large au plus étroit)."""
        out = []
        start, bits = int(net.network_address), net.max_prefixlen
        cls = type(net)
        for p in sorted(self._by_prefix[net.version]):
            if p >= net.prefixlen:
                break
            key = start >> (bits - p)
            if key in self._by_prefix[net.version][p]:
                out.append(cls((key << (bits - p), p)))
        return out

    def subnets(self, net: Network) -> list[Network]:
        """Réseaux connus strictement contenus dans `net`, par adresse croissante."""
        starts = self._starts[net.version]
        lo = bisect.bisect_left(starts, (int(net.network_address), -1))
        hi = bisect.bisect_right(starts, (int(net.broadcast_address), net.max_prefixlen + 1))
        cls = type(net)
        return [cls((a, p)) for a, p in starts[lo:hi] if p > net.prefixlen]


def parse_batch(text: str, existing_values: list[str], warn_v4: int, warn_v6: int) -> list[Parsed]:
    """Analyse d'un collage : coût quasi linéaire (index des réseaux connus), sans base."""
    seen = set(existing_values)
    index = CoverIndex(ipaddress.ip_network(v, strict=False) for v in existing_values)
    out: list[Parsed] = []
    for line in text.splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            value, net, changed = normalize(raw)
        except ValueError:
            out.append(Parsed(raw, None, None, "invalid", []))
            continue
        if value in seen:
            out.append(Parsed(raw, value, net, "duplicate", []))
            continue
        warns = ([_covered_by(value, o) for o in index.supernets(net)]
                 + [_covers(value, o) for o in index.subnets(net)]
                 + _special_and_broad(net, warn_v4, warn_v6))
        if changed and is_mapped_input(raw, net):
            warns.insert(0, Warn("NORMALIZED", f"{raw} (IPv4 mappée en IPv6) a été converti en "
                                               f"IPv4 : {value}."))
        elif changed:
            warns.insert(0, Warn("NORMALIZED", f"{raw} a été normalisé en {value}."))
        seen.add(value)
        index.add(net)
        out.append(Parsed(raw, value, net, "ok", warns))
    return out


def sort_key(net: Network) -> tuple[int, int, int]:
    return (net.version, int(net.network_address), net.prefixlen)


def render_file(values: list[str], include_ipv6: bool) -> str:
    nets = [ipaddress.ip_network(v, strict=False) for v in values]
    if not include_ipv6:
        nets = [n for n in nets if n.version == 4]
    nets.sort(key=sort_key)
    return "".join(format_network(n) + "\n" for n in nets)
