# VPN Finder

**VPN Finder** is a small, cross-platform Python CLI utility for checking whether your device appears to be using a VPN and reviewing basic privacy signals.

> **Important:** This tool does not create, provide, or connect to a VPN. It cannot hide your IP address by itself. To mask your public IP, first connect to a reputable VPN provider; then use this tool to inspect the connection.

## Features

- Checks the public IP address using two independent HTTPS services.
- Shows the DNS resolvers configured on the device.
- Inspects active network interface names and the default route for common VPN indicators (WireGuard, TUN/TAP, OpenVPN, and similar).
- Gives a cautious status summary and explains uncertainty.
- Read-only: it does not change network settings, install certificates, or modify DNS.
- Uses only the Python standard library.

## Requirements

- Python 3.9 or newer
- Internet access for public-IP checks

Works on Linux, macOS, and Windows. Some platform details may be unavailable depending on permissions and network configuration.

## Run

```bash
python vpn_finder.py
```

On some systems, use `python3` instead of `python`.

## Understanding the report

- **Public IP:** The address websites can see for your connection at the time of the check. If a VPN is working as expected, this will commonly be the VPN exit address rather than your ISP-assigned address.
- **VPN interface indicators:** A heuristic based on interface names and routing information. It is not definitive; some VPN apps use ordinary-looking interface names.
- **Configured DNS:** The resolvers listed in the operating system's local network configuration. This is not a full DNS-leak test and does not prove which resolver every application uses.

For a stronger privacy check, compare the public IP shown while disconnected and while connected to your VPN. Do not share your public IP or diagnostic report publicly.

## Privacy

The program sends HTTPS requests to `api.ipify.org` and `checkip.amazonaws.com` to retrieve your public IP. Those services necessarily receive the request's source IP. The program does not save the result to disk or send it to this project's author.

## Limitations

- A VPN indicator is not proof that all traffic is routed through a VPN.
- This CLI cannot inspect browser WebRTC behavior or guarantee the absence of DNS, IPv6, or traffic leaks.
- A public-IP change alone is not proof of anonymity or complete protection.
- Use a trusted VPN provider and review its privacy policy and security practices.

## License

MIT
