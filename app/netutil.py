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


def normalize(raw: str) -> tuple[str, Network, bool]:
    stripped = raw.strip()
    if "%" in stripped:
        raise ValueError(f"identifiant de zone non autorisé : {stripped}")
    net = ipaddress.ip_network(stripped, strict=False)
    value = format_network(net)
    return value, net, value != stripped


def analyze(net: Network, existing: list[Network], warn_v4: int, warn_v6: int) -> list[Warn]:
    warns: list[Warn] = []
    value = format_network(net)
    for other in existing:
        if other.version != net.version or other == net:
            continue
        if net.subnet_of(other):
            warns.append(Warn("COVERED_BY", f"{value} est déjà couvert par {format_network(other)}."))
        elif other.subnet_of(net):
            warns.append(Warn("COVERS", f"{value} couvre l'entrée existante {format_network(other)}."))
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


def parse_batch(text: str, existing_values: list[str], warn_v4: int, warn_v6: int) -> list[Parsed]:
    seen = set(existing_values)
    known: list[Network] = [ipaddress.ip_network(v, strict=False) for v in existing_values]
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
        warns = analyze(net, known, warn_v4, warn_v6)
        if changed:
            warns.insert(0, Warn("NORMALIZED", f"{raw} a été normalisé en {value}."))
        seen.add(value)
        known.append(net)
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
