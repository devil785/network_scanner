from __future__ import annotations

import json
import os
import platform
import re
import socket
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class HostnameInfo:
    hostname: Optional[str]
    mac: Optional[str]
    vendor: str


_MAC_RE = re.compile(
    r"(?i)\b([0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{2}(?:-[0-9a-f]{2}){5})\b"
)


def _normalize_mac(mac: str) -> Optional[str]:
    mac = mac.strip()
    if not mac:
        return None

    # AA:BB:CC:DD:EE:FF
    if ":" in mac:
        parts = mac.split(":")
        if len(parts) != 6 or any(len(p) != 2 for p in parts):
            return None
        return ":".join(p.upper() for p in parts)

    # 0011.2233.4455
    if "." in mac and mac.count(".") == 2:
        compact = mac.replace(".", "")
        if len(compact) != 12:
            return None
        return ":".join(compact[i : i + 2].upper() for i in range(0, 12, 2))

    # AA-BB-CC-DD-EE-FF
    if "-" in mac and mac.count("-") == 5:
        parts = mac.split("-")
        if len(parts) != 6 or any(len(p) != 2 for p in parts):
            return None
        return ":".join(p.upper() for p in parts)

    return None


@lru_cache(maxsize=1)
def _load_oui_map() -> dict[str, str]:
    """
    Load OUI mapping from network_scanner/oui.json.

    Map keys are uppercase 6 hex chars (first 3 bytes) like "AABBCC".
    """
    oui_path = Path(__file__).resolve().parent / "oui.json"
    try:
        data = json.loads(oui_path.read_text(encoding="utf-8"))
        out: dict[str, str] = {}
        if isinstance(data, dict):
            for k, v in data.items():
                key = str(k).replace("-", "").replace(":", "").strip().upper()
                if len(key) >= 6:
                    key = key[:6]
                if len(key) == 6 and isinstance(v, str) and v.strip():
                    out[key] = v.strip()
        return out
    except Exception:
        return {}


def vendor_from_mac(mac: Optional[str]) -> str:
    if not mac:
        return "Unknown"
    parts = mac.split(":")
    if len(parts) < 3:
        return "Unknown"
    prefix = (parts[0] + parts[1] + parts[2]).upper()
    oui_map = _load_oui_map()
    return oui_map.get(prefix, "Unknown")


def reverse_dns(ip: str, timeout: float = 2.0) -> HostnameInfo:
    """
    Perform a reverse DNS lookup + best-effort MAC/vendor lookup for an IP address.

    Returns HostnameInfo(hostname=None, mac=None, vendor="Unknown") if lookup fails.
    """
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        name, _, _ = socket.gethostbyaddr(ip)
        hostname = name.rstrip(".")
    except Exception:
        hostname = None
    finally:
        socket.setdefaulttimeout(old_timeout)

    mac = mac_from_system(ip)
    vendor = vendor_from_mac(mac)
    return HostnameInfo(hostname=hostname, mac=mac, vendor=vendor)


def mac_from_system(ip: str, timeout_s: float = 2.0) -> Optional[str]:
    """
    Cross-platform best-effort MAC lookup without raw packet crafting.

    Linux:
      - try: ip neigh <ip>
      - fallback: arp -n <ip>
    macOS:
      - arp -a <ip> (best-effort)
    Windows:
      - arp -a <ip>
    """
    system = platform.system().lower()

    try:
        if "linux" in system:
            # ip neigh <ip> is often more reliable than arp -n on modern distros
            cmd = ["ip", "neigh", "show", ip]
            out = _run_capture(cmd, timeout_s)
            mac = _extract_first_mac(out)
            if mac:
                return mac

            cmd = ["arp", "-n", ip]
            out = _run_capture(cmd, timeout_s)
            return _extract_first_mac(out)

        if "darwin" in system or "mac" in system:
            cmd = ["arp", "-a", ip]
            out = _run_capture(cmd, timeout_s)
            return _extract_first_mac(out)

        # Windows and other: use arp -a
        cmd = ["arp", "-a", ip]
        out = _run_capture(cmd, timeout_s)
        return _extract_first_mac(out)

    except Exception:
        return None


def _run_capture(cmd: list[str], timeout_s: float) -> str:
    completed = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=timeout_s,
        check=False,
        text=True,
    )
    return completed.stdout or ""


def _extract_first_mac(text: str) -> Optional[str]:
    match = _MAC_RE.search(text or "")
    if not match:
        return None
    normalized = _normalize_mac(match.group(1))
    return normalized
