import argparse
import sys
import time
from typing import Iterable, Sequence

from .export import Exporter
from .scanner import NetworkScanner
from .utils import parse_ports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="home-network-scanner",
        description="Home Network Scanner: safe local host discovery and TCP connect port scanning.",
    )

    parser.add_argument(
        "--subnet",
        required=True,
        help="Network subnet to scan, e.g. 192.168.1.0/24",
    )

    parser.add_argument(
        "--ports",
        default="22,80,443,445,3389",
        help="Comma-separated list of TCP ports to scan, e.g. 22,80,443",
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Timeout per probe in seconds (default: 1.0)",
    )

    parser.add_argument(
        "--threads",
        type=int,
        default=200,
        help="Thread count for discovery and scanning (default: 200)",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Export results to JSON",
    )

    parser.add_argument(
        "--csv",
        action="store_true",
        help="Export results to CSV",
    )

    return parser


def format_ports(ports: Iterable[int]) -> str:
    return ",".join(str(p) for p in sorted(ports))


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Validate CLI arguments
    if args.threads < 1:
        parser.error("--threads must be >= 1")

    if args.timeout <= 0:
        parser.error("--timeout must be > 0")

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        parser.error(str(e))
        return 2

    scanner = NetworkScanner(
        timeout=args.timeout,
        threads=args.threads,
    )

    exporter = Exporter(
        enable_json=args.json,
        enable_csv=args.csv,
    )

    start = time.perf_counter()

    try:
        results = scanner.scan(
            subnet=args.subnet,
            ports=ports,
        )
    except Exception as e:
        print(f"Scan failed: {e}", file=sys.stderr)
        return 1

    elapsed = time.perf_counter() - start

    # CLI output
    print("=" * 50)
    print("Home Network Scanner")
    print("=" * 50)

    for host in results.hosts:
        open_ports = sorted(
            p for p, is_open in host.ports.items()
            if is_open
        )

        open_ports_str = format_ports(open_ports)

        print()
        print(f"Host: {host.ip}")
        print(f"Hostname: {host.hostname or '-'}")
        print(f"MAC: {host.mac or '-'}")
        print(f"Vendor: {getattr(host, 'vendor', None) or 'Unknown'}")
        print(
            f"Open Ports: "
            f"{open_ports_str if open_ports else '-'}"
        )

    print()
    print("=" * 50)
    print(f"Scan completed in {elapsed:.2f} seconds")
    print(f"Hosts found: {len(results.hosts)}")
    print("=" * 50)

    try:
        paths = exporter.export(results)

        if paths:
            print("\nExported reports:")
            for p in paths:
                print(f" - {p}")

    except Exception as e:
        print(
            f"Warning: failed to export reports: {e}",
            file=sys.stderr,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))