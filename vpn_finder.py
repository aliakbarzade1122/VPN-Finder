#!/usr/bin/env python3
"""Read-only VPN and network privacy diagnostics. Python 3.9+; stdlib only."""

from __future__ import annotations

import argparse
import json
import platform
import re
import shutil
import socket
import subprocess
import urllib.request
from datetime import datetime, timezone


IP_SERVICES = (
    "https://api.ipify.org",
    "https://checkip.amazonaws.com",
)
VPN_HINTS = (
    "wireguard", "wg", "tun", "tap", "tailscale", "zerotier",
    " utun", "ppp", "ipsec", "openvpn", "proton", " nord",
)


def run_command(args: list[str], timeout: int = 5) -> str:
    """Run a local read-only diagnostic command, returning empty text on failure."""
    try:
        result = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, check=False
        )
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def get_public_ip(url: str) -> dict:
    request = urllib.request.Request(
        url, headers={"User-Agent": "VPN-Finder/1.0"}
    )
    try:
        with urllib.request.urlopen(request, timeout=7) as response:
            value = response.read(128).decode("ascii", errors="replace").strip()
        # Validate that the service returned an IP address, not an HTML error page.
        socket.inet_pton(socket.AF_INET if "." in value else socket.AF_INET6, value)
        return {"service": url, "ip": value, "ok": True}
    except Exception as exc:
        return {"service": url, "ip": None, "ok": False,
                "error": type(exc).__name__}


def get_interfaces() -> list[str]:
    system = platform.system().lower()
    output = ""

    if system == "linux":
        output = run_command(["ip", "-o", "link", "show"])
        if output:
            names = []
            for line in output.splitlines():
                match = re.search(r"^\d+:\s+([^:@]+)", line)
                if match:
                    names.append(match.group(1))
            return names
        output = run_command(["ifconfig", "-a"])
        return re.findall(r"^([\w.:-]+):", output, flags=re.MULTILINE)

    if system == "darwin":
        output = run_command(["ifconfig", "-l"])
        return output.split() if output else []

    if system == "windows":
        output = run_command(
            ["netsh", "interface", "show", "interface"]
        )
        names = []
        for line in output.splitlines():
            if re.search(r"Connected|Disconnected|已连接|已断开", line, re.I):
                parts = line.split()
                if len(parts) >= 4:
                    names.append(" ".join(parts[3:]))
        return names

    return []


def get_default_route() -> str | None:
    system = platform.system().lower()
    if system == "linux":
        output = run_command(["ip", "route", "show", "default"])
        return output.splitlines()[0] if output else None
    if system == "darwin":
        output = run_command(["route", "-n", "get", "default"])
        for line in output.splitlines():
            if "interface:" in line:
                return line.strip()
    if system == "windows":
        output = run_command(["route", "print", "-4"])
        for line in output.splitlines():
            if re.match(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0", line):
                return line.strip()
    return None


def get_dns_servers() -> list[str]:
    system = platform.system().lower()
    found: set[str] = set()

    if system == "linux":
        try:
            with open("/etc/resolv.conf", encoding="utf-8") as file:
                for line in file:
                    match = re.match(r"\s*nameserver\s+(\S+)", line)
                    if match:
                        found.add(match.group(1))
        except OSError:
            pass

    elif system == "darwin":
        output = run_command(["scutil", "--dns"])
        found.update(re.findall(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F:.%]+)", output))

    elif system == "windows":
        output = run_command(["ipconfig", "/all"])
        for line in output.splitlines():
            if "DNS Servers" in line:
                value = line.split(":", 1)[-1].strip()
                if value:
                    found.add(value)
            elif found and line.startswith(" ") and re.fullmatch(r"[0-9a-fA-F:.%]+", line.strip()):
                found.add(line.strip())

    return sorted(found)


def find_vpn_hints(interfaces: list[str], route: str | None) -> list[str]:
    haystack = " ".join(interfaces + ([route] if route else [])).lower()
    hints = []
    for hint in VPN_HINTS:
        if hint.strip() and hint.strip() in haystack:
            hints.append(hint.strip())
    return sorted(set(hints))


def build_report() -> dict:
    checks = [get_public_ip(url) for url in IP_SERVICES]
    valid_ips = sorted({item["ip"] for item in checks if item["ok"]})
    interfaces = get_interfaces()
    route = get_default_route()
    hints = find_vpn_hints(interfaces, route)

    if len(valid_ips) == 1:
        ip_status = "One public-IP service responded; verify manually if needed."
    elif len(valid_ips) == 2 and valid_ips[0] == valid_ips[1]:
        ip_status = "Both services agree on the public IP."
    elif len(valid_ips) == 2:
        ip_status = "Services returned different IPs; network routing may vary."
    else:
        ip_status = "Could not obtain a public IP from the configured services."

    if hints:
        vpn_status = "Possible VPN-related interface or route indicator found."
    else:
        vpn_status = "No common VPN indicator detected; this does not prove VPN is off."

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "platform": platform.platform(),
        "public_ip_checks": checks,
        "public_ip_summary": ip_status,
        "interfaces": interfaces,
        "default_route": route,
        "vpn_indicators": hints,
        "vpn_summary": vpn_status,
        "dns_servers": get_dns_servers(),
        "limitations": [
            "Interface-name detection is heuristic and can miss VPN software.",
            "Configured DNS is not proof of which resolver every app uses.",
            "This is not a full DNS, IPv6, WebRTC, or traffic-leak test.",
            "A changed public IP does not guarantee anonymity or complete protection.",
        ],
    }


def print_report(report: dict) -> None:
    print("\nVPN FINDER — NETWORK PRIVACY REPORT")
    print("=" * 42)
    print(f"Time (UTC): {report['timestamp_utc']}")
    print(f"System:     {report['platform']}")

    print("\nPUBLIC IP")
    for item in report["public_ip_checks"]:
        status = item["ip"] if item["ok"] else f"Unavailable ({item['error']})"
        print(f"  {item['service']}: {status}")
    print(f"  Summary: {report['public_ip_summary']}")

    print("\nVPN INDICATORS")
    print(f"  {report['vpn_summary']}")
    print("  Matching hints: " + (", ".join(report["vpn_indicators"]) or "None"))
    print("  Default route: " + (report["default_route"] or "Unavailable"))

    print("\nNETWORK INTERFACES")
    for name in report["interfaces"]:
        print(f"  - {name}")
    if not report["interfaces"]:
        print("  Unavailable")

    print("\nCONFIGURED DNS SERVERS")
    for server in report["dns_servers"]:
        print(f"  - {server}")
    if not report["dns_servers"]:
        print("  Unavailable")

    print("\nLIMITATIONS")
    for note in report["limitations"]:
        print(f"  - {note}")
    print("\nPrivacy note: public-IP services receive your source IP during the check.")
    print("No report is saved unless you redirect the output yourself.\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Read-only VPN and network privacy diagnostics."
    )
    parser.add_argument(
        "--json", action="store_true", help="Print the report as JSON."
    )
    args = parser.parse_args()

    report = build_report()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
