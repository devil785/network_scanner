from __future__ import annotations

import ipaddress
from typing import Iterable, List


def parse_ports(ports_csv: str) -> List[int]:
    """
    Parse a comma-separated list of TCP ports into a sorted unique list.

    Example: "22,80,443" -> [22, 80, 443]
    """
    ports_csv = (ports_csv or "").strip()
    if not ports_csv:
        raise ValueError("At least one port must be provided via --ports")

    ports: set[int] = set()
    for part in ports_csv.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            p = int(part, 10)
        except ValueError as e:
            raise ValueError(f"Invalid port value: {part!r}") from e
        if p < 1 or p > 65535:
            raise ValueError(f"Port out of range (1-65535): {p}")
        ports.add(p)

    if not ports:
        raise ValueError("No valid ports provided via --ports")

    return sorted(ports)


def parse_subnet(subnet: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """
    Parse and validate a subnet (IPv4 or IPv6) from user input.
    """
    if not subnet or not subnet.strip():
        raise ValueError("Subnet must not be empty")

    try:
        return ipaddress.ip_network(subnet.strip(), strict=False)
    except ValueError as e:
        raise ValueError(f"Invalid subnet: {subnet!r}. Expected CIDR like 192.168.1.0/24") from e


def iter_host_ips(network: ipaddress._BaseNetwork) -> Iterable[str]:
    """
    Iterate over usable host IP addresses in a network.
    """
    for ip in network.hosts():
        yield str(ip)
