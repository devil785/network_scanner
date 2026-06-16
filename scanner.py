from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Iterable, List

from network_scanner.export import ScanResults # type: ignore
from network_scanner.hostname import reverse_dns # type: ignore
from network_scanner.host_discovery import HostDiscovery # type: ignore
from network_scanner.port_scanner import PortScanner # type: ignore


@dataclass
class DiscoveredHostInfo:
    ip: str
    hostname: str | None
    mac: str | None
    vendor: str
    ports: dict[int, bool]


class NetworkScanner:
    """
    High-level scanner orchestrating:
    - host discovery
    - hostname resolution (reverse DNS)
    - optional MAC/vendor enrichment (best-effort)
    - safe TCP port scanning
    """

    def __init__(self, timeout: float = 1.0, threads: int = 200) -> None:
        self.timeout = timeout
        self.threads = threads
        self.discovery = HostDiscovery(timeout=timeout, threads=threads)
        self.port_scanner = PortScanner(timeout=timeout, threads=threads)

    def scan(self, subnet: str, ports: Iterable[int]) -> ScanResults:
        start = time.perf_counter()
        ips = self.discovery.discover(subnet=subnet)

        hosts: List[DiscoveredHostInfo] = []
        if ips:
            port_results = self.port_scanner.scan_many(ips=ips, ports=ports)
            for pr in port_results:
                hn = reverse_dns(pr.ip, timeout=min(2.0, self.timeout * 2))
                hosts.append(
                    DiscoveredHostInfo(
                        ip=pr.ip,
                        hostname=hn.hostname,
                        mac=hn.mac,
                        vendor=hn.vendor,
                        ports=pr.ports,
                    )
                )

        elapsed = time.perf_counter() - start
        return ScanResults(
            subnet=subnet,
            hosts=hosts,
            elapsed_seconds=elapsed,
            ports_scanned=sorted(set(int(p) for p in ports)),
            ips_found=len(ips),
        )
