from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, Iterable, List, Tuple


@dataclass(frozen=True)
class PortScanResult:
    ip: str
    ports: Dict[int, bool]


class PortScanner:
    """
    Safe TCP connect scanner (no raw packets, no exploitation).

    For each target port: attempt socket connection; if connect succeeds -> OPEN.
    """

    def __init__(self, timeout: float = 1.0, threads: int = 200) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be > 0")
        if threads <= 0:
            raise ValueError("threads must be > 0")
        self.timeout = timeout
        self.threads = threads

    def scan_host(self, ip: str, ports: Iterable[int]) -> Dict[int, bool]:
        """
        Scan user-specified ports on a single host.

        Returns a dict: {port: is_open}.
        """
        port_list = sorted(set(int(p) for p in ports))
        if not port_list:
            return {}

        results: Dict[int, bool] = {}

        def probe(p: int) -> Tuple[int, bool]:
            return p, self._tcp_connect(ip, p)

        with ThreadPoolExecutor(max_workers=min(self.threads, len(port_list) or 1)) as executor:
            future_to_port = {executor.submit(probe, p): p for p in port_list}
            for fut in as_completed(future_to_port):
                p = future_to_port[fut]
                try:
                    port, is_open = fut.result()
                    results[port] = is_open
                except Exception:
                    results[p] = False

        # ensure all ports present
        for p in port_list:
            results.setdefault(p, False)
        return results

    def scan_many(self, ips: Iterable[str], ports: Iterable[int]) -> List[PortScanResult]:
        """
        Scan multiple hosts. Returns list of PortScanResult for each host.
        """
        ip_list = list(ips)
        port_list = sorted(set(int(p) for p in ports))
        if not ip_list:
            return []
        if not port_list:
            return []

        # One host per task; inside each host we parallelize ports.
        # This keeps the global thread usage reasonable.
        max_workers = min(self.threads, len(ip_list))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(self.scan_host, ip, port_list): ip for ip in ip_list}
            out: List[PortScanResult] = []
            for fut in as_completed(futures):
                ip = futures[fut]
                try:
                    ports_dict = fut.result()
                except Exception:
                    ports_dict = {p: False for p in port_list}
                out.append(PortScanResult(ip=ip, ports=ports_dict))
        return out

    def _tcp_connect(self, ip: str, port: int) -> bool:
        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                return True
        except Exception:
            return False
