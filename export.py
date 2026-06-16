from __future__ import annotations

import csv
import json
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class ScanResults:
    subnet: str
    hosts: list
    elapsed_seconds: float
    ports_scanned: list[int]
    ips_found: int


class Exporter:
    """
    Export scan results to JSON and/or CSV.

    Output files:
      reports/scan_<timestamp>.json
      reports/scan_<timestamp>.csv
    """

    def __init__(
        self,
        enable_json: bool = False,
        enable_csv: bool = False,
        reports_dir: str = "reports",
    ) -> None:
        self.enable_json = enable_json
        self.enable_csv = enable_csv
        self.reports_dir = Path(reports_dir)

    def export(self, results: ScanResults) -> list[str]:
        # Ensure default reports directory exists for safety.
        os.makedirs("reports", exist_ok=True)

        # Also ensure the configured directory exists.
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        ts = time.strftime("%Y%m%d_%H%M%S")
        paths: list[str] = []

        if self.enable_json:
            json_path = self.reports_dir / f"scan_{ts}.json"
            with json_path.open("w", encoding="utf-8") as f:
                json.dump(asdict(results), f, indent=2, default=str)
            paths.append(str(json_path))

        if self.enable_csv:
            csv_path = self.reports_dir / f"scan_{ts}.csv"
            self._write_csv(csv_path, results)
            paths.append(str(csv_path))

        return paths

    def _write_csv(self, csv_path: Path, results: ScanResults) -> None:
        # Each host-port becomes a row for easier analysis.
        fieldnames = [
            "ip",
            "hostname",
            "mac",
            "vendor",
            "port",
            "state",
            "subnet",
            "elapsed_seconds",
        ]
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for host in results.hosts:
                ports = getattr(host, "ports", {})
                for port, is_open in sorted(ports.items(), key=lambda x: int(x[0])):
                    writer.writerow(
                        {
                            "ip": getattr(host, "ip", ""),
                            "hostname": getattr(host, "hostname", "") or "",
                            "mac": getattr(host, "mac", "") or "",
                            "vendor": getattr(host, "vendor", "") or "Unknown",
                            "port": port,
                            "state": "OPEN" if is_open else "CLOSED",
                            "subnet": results.subnet,
                            "elapsed_seconds": f"{results.elapsed_seconds:.4f}",
                        }
                    )

        # _write_csv complete
