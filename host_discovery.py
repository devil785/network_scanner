from __future__ import annotations

import ipaddress
import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable, Optional

from network_scanner.utils import iter_host_ips # type: ignore


@dataclass(frozen=True)
class DiscoveredHost:
    ip: str
    is_up: bool


class HostDiscovery:
    """
    Discover live hosts in a network.

    Strategy:
    - Try ICMP ping where possible
    - If ICMP is unavailable/blocked, fall back to TCP connect probe on common ports
      is handled by the port scanner later; for discovery we use a lightweight TCP connect
      to avoid raw packet crafting.

    Note: ICMP availability depends on OS privileges and local firewall rules.
    """

    def __init__(self, timeout: float = 1.0, threads: int = 200) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be > 0")
        if threads <= 0:
            raise ValueError("threads must be > 0")
        self.timeout = timeout
        self.threads = threads

    def discover(self, subnet: str) -> list[str]:
        """
        Return list of IPs considered "up" within the given subnet.
        """
        network = ipaddress.ip_network(subnet, strict=False)

        ips = list(iter_host_ips(network))
        if not ips:
            return []

        results: list[str] = []
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_ip = {executor.submit(self._probe_ip, ip_str): ip_str for ip_str in ips}
            for fut in as_completed(future_to_ip):
                ip_str = future_to_ip[fut]
                try:
                    if fut.result():
                        results.append(ip_str)
                except Exception:
                    # Discovery must not fail the whole scan.
                    continue

        return sorted(set(results), key=lambda x: tuple(int(p) for p in x.split(".")) if "." in x else (0,))

    def _probe_ip(self, ip: str) -> bool:
        # ICMP attempt
        if self._icmp_ping_available():
            if self._icmp_ping(ip):
                return True

        # TCP connect fallback: attempt connect to 443 then 80 then 22 (cheap)
        # This is NOT "port scanning"—it is only a best-effort liveness probe.
        for port in (443, 80, 22):
            if self._tcp_connect_probe(ip, port):
                return True
        return False

    def _icmp_ping_available(self) -> bool:
        # We can attempt to call system ping. If missing, just skip.
        # Windows 'ping -n 1 -w <ms>' supports.
        return True

    def _icmp_ping(self, ip: str) -> bool:
        """
        Best-effort ICMP ping using system ping command.
        """
        system = platform.system().lower()
        timeout_ms = max(1, int(self.timeout * 1000))

        try:
            if "windows" in system:
                # Windows:
                # -n 1 : count 1
                # -w 1000 : timeout in ms
                cmd = ["ping", "-n", "1", "-w", "1000", ip]
            else:
                # Linux/macOS:
                # -c 1 : count 1
                # -W 1 : timeout in seconds
                cmd = ["ping", "-c", "1", "-W", "1", ip]

            completed = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=self.timeout + 1.0,
                check=False,
            )
            return completed.returncode == 0
        except Exception:
            return False

    def _tcp_connect_probe(self, ip: str, port: int) -> bool:
        """
        TCP connect probe used only as a fallback liveness check.
        """
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                return True
        except Exception:
            return False
