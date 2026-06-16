# Home Network Scanner

Home Network Scanner is a safe, production-quality local tool to discover live hosts in a user-specified subnet and optionally scan a user-specified set of TCP ports using **TCP connect** (no raw packets, no exploits, no brute force, no credential attacks).

## Supported Platforms
- Linux
- macOS
- Windows

## Project Layout
```text
network_scanner/
├── __init__.py
├── cli.py
├── scanner.py
├── host_discovery.py
├── port_scanner.py
├── hostname.py
├── export.py
├── utils.py
├── oui.json
├── requirements.txt
└── reports/
```

## Installation (Python 3.11+)
```bash
cd network_scanner
python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate

python -m pip install -r requirements.txt
```

This project uses only the Python standard library.

## Usage
### Discover hosts and scan default ports
```bash
python cli.py --subnet 192.168.1.0/24
```

### Scan only specific ports
```bash
python cli.py --subnet 192.168.1.0/24 --ports 22,80,443
```

### Configure timeout and thread count
```bash
python cli.py --subnet 192.168.1.0/24 --timeout 1.0 --threads 200
```

### Export reports
```bash
python cli.py --subnet 192.168.1.0/24 --json
python cli.py --subnet 192.168.1.0/24 --csv
python cli.py --subnet 192.168.1.0/24 --json --csv
```

Exports are written to:
- `reports/scan_<timestamp>.json`
- `reports/scan_<timestamp>.csv`

The exporter creates the `reports/` directory automatically.

## Security / Safety Guarantees
- **No raw packet crafting**
- **No exploit functionality**
- **No brute force**
- **No credential attacks**

Only scans:
- hosts discovered within `--subnet`
- ports explicitly provided by `--ports` (or defaults)

Port checks use `socket.create_connection()` (TCP connect), which is safe and non-exploitative.

## ICMP vs TCP fallback
Host discovery attempts to run the system `ping` command where available:

- Linux/macOS: `ping -c 1 -W 1 <ip>`
- Windows: `ping -n 1 -w 1000 <ip>`

If ICMP fails/blocked, the scanner uses a lightweight TCP connect liveness probe as a fallback (not a full port scan).

## Vendor enrichment (OUI)
For each discovered host, the scanner attempts to obtain a MAC address from local OS networking tables (no raw packets).
It then performs a best-effort vendor lookup by MAC OUI prefix using the embedded `oui.json` file.

- OUI DB: `network_scanner/oui.json`
- If the vendor cannot be determined, the scanner outputs `Unknown`

## Example output (CLI)
When running:
```bash
python cli.py --subnet 192.168.1.0/24
```

You’ll see entries like:
- `Host: <ip>`
- `Hostname: <reverse-dns or ->`
- `MAC: <mac or ->`
- `Vendor: <vendor or Unknown>`
- `Open Ports: <ports or ->`

## Unit-test readiness
Core logic is encapsulated in classes (`HostDiscovery`, `PortScanner`, `NetworkScanner`, `Exporter`) with small, testable methods and type hints.
You can unit-test by mocking:
- subprocess/system ping
- reverse DNS / ARP parsing
- socket connection outcomes

## Notes
- Reverse DNS may return `-` / missing values if lookup fails.
- MAC/vendor enrichment is best-effort and depends on local OS networking utilities and permissions.
- Vendor lookup uses a local `oui.json` dataset; unknown vendors are reported as `Unknown`.
