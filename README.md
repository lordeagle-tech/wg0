# wg0

`wg0` is a small Python command-line tool for managing WireGuard tunnels on
Windows, together with a Bash installer for setting up a full-tunnel WireGuard
server on a Linux VPS.

The Windows client wraps the official WireGuard for Windows tools. The VPS
script configures WireGuard, IP forwarding, NAT, and per-device client
configurations.

## Features

- Inspect and validate WireGuard `.conf` files.
- Install, remove, list, and check Windows WireGuard tunnels.
- Configure full-tunnel IPv4 and IPv6 routes and DNS for an existing peer.
- Generate WireGuard private, public, and preshared keys.
- Set up a WireGuard VPS and generate a laptop client configuration.
- Add named phone or computer peers with stable tunnel IPs and optional QR
  codes for the WireGuard mobile app.
- Check each VPS peer's last successful handshake and traffic counters.
- Temporarily disconnect Tailscale while starting a full-tunnel profile through
  `wg0.py`, and restore it on disconnect if it was previously connected.

## Requirements

### Windows client

- Windows 10 or 11.
- Python 3.10 or later.
- Official [WireGuard for Windows](https://www.wireguard.com/install/) installed.
- Administrator approval for tunnel start/stop (the CLI requests it through UAC).
- Optional: Tailscale CLI installed and available on `PATH` or in its standard
  Program Files location for Tailscale coordination.

### Linux VPS

- A Debian/Ubuntu, Fedora, or RHEL-based VPS using `systemd`.
- Root access (`root` or `sudo`).
- A public IPv4 address and UDP access to the configured WireGuard port
  (default `51820`) through both the VPS provider firewall and the host firewall.
- `bash`, `curl`, `ip`, and `systemctl`; the script installs WireGuard tools and
  `qrencode` when supported by the detected package manager.

> **Note:** Alpine is not currently supported by the VPS installer because it
> uses `systemctl`.

## VPS setup

Copy `vps-setup.sh` to the VPS and run it as root:

```bash
scp vps-setup.sh root@YOUR_VPS:/root/
ssh root@YOUR_VPS
bash /root/vps-setup.sh
```

The installer asks for the VPS public IPv4 address; press Enter to try
auto-detection. The address is written into the generated client config as its
WireGuard `Endpoint`. For non-interactive use, set `PUBLIC_IP`:

```bash
PUBLIC_IP=203.0.113.9 bash /root/vps-setup.sh
```

The initial setup creates `client1.conf` in the current working directory by
default (usually `/root` when run from a root shell). It contains the laptop's
private key, so transfer it securely and do not publish or commit it.

### Add a phone or another device

Create a separate peer for each device:

```bash
sudo bash /root/vps-setup.sh --add-client iphone
```

The script saves `iphone.conf` in the current directory and displays its
contents. If `qrencode` is available, it also prints a QR code. In the iPhone
WireGuard app, choose **Add a Tunnel → Create from QR Code** and scan it.
Alternatively, transfer the config securely and import it manually.

Each device gets a distinct key and tunnel IP. Re-running `--add-client` with
the same name reuses its existing peer and config rather than creating another
assignment. Keep the device config safe: it contains that device's private key.

### Check peer handshakes

On the VPS, run:

```bash
sudo bash /root/vps-setup.sh --status
```

The output shows each named peer's latest successful handshake time in UTC and
its received/sent byte counts. `never` means WireGuard has no handshake time
recorded for that peer. The command reports status only; it does not capture
handshake packet contents or display keys.

## Windows client

Save the generated `client1.conf` on the laptop, open PowerShell in this
project directory, then validate and connect:

```powershell
python wg0.py validate C:\path\to\client1.conf
python wg0.py up C:\path\to\client1.conf
```

The tunnel name is the config filename without `.conf`. For example,
`client1.conf` is managed as `client1`.

Check the tunnel status and public egress IP:

```powershell
python wg0.py status client1
Invoke-RestMethod https://api.ipify.org
```

Disconnect the tunnel:

```powershell
python wg0.py down client1
```

### Configure an existing profile for full tunneling

The VPS-generated profile is already configured for full-tunnel routing. For
another existing profile, set its VPS endpoint, default routes, and DNS with:

```powershell
python wg0.py full-tunnel client1.conf YOUR_VPS_IPV4 --dry-run
python wg0.py full-tunnel client1.conf YOUR_VPS_IPV4
python wg0.py down client1
python wg0.py up client1.conf
```

The command sets `AllowedIPs = 0.0.0.0/0, ::/0`, keeps configured DNS or
defaults to `1.1.1.1, 1.0.0.1`, and rejects conflicting routes from other
peers. Use `--dns` to select DNS server IPs:

```powershell
python wg0.py full-tunnel client1.conf YOUR_VPS_IPV4 --dns "9.9.9.9, 149.112.112.112"
```

## Command reference

```text
python wg0.py show <config>
python wg0.py validate <config>
python wg0.py up <config> [--dry-run]
python wg0.py down <tunnel> [--dry-run]
python wg0.py status [<tunnel>]
python wg0.py list
python wg0.py keygen
python wg0.py pubkey <private-key>
python wg0.py psk
python wg0.py endpoint <config> [host:port] [--peer N] [--dry-run]
python wg0.py full-tunnel <config> <vps-ip> [--peer N] [--dns IP[,IP...]] [--dry-run]
```

## Tailscale coordination and routing notes

- When started with `wg0.py up`, a full-tunnel profile checks whether Tailscale
  is online and runs `tailscale down` first. `wg0.py down` reconnects Tailscale
  only if it was online before WireGuard started.
- This coordination only applies to `wg0.py up/down`. It does not intercept
  WireGuard's automatic service startup after a reboot or tunnels toggled
  directly in another app.
- The VPS must support IPv6 forwarding for IPv6 internet access. If the VPS is
  IPv4-only, use an IPv4-only client route or IPv6 traffic may not work.
- There is no kill switch: when WireGuard is disconnected, normal network
  routing resumes.
- The VPS script's tests mock system commands. Verify the WireGuard handshake,
  DNS, and public egress IP on the actual VPS and client after setup.

## Development and tests

Run the Windows-client tests (no WireGuard installation or administrator
privileges required):

```bash
python -m unittest -v
```

Run the VPS script tests from a Bash environment:

```bash
bash test_vps_setup.sh
```

The VPS tests stub Linux commands and check generated configurations, route and
NAT settings, device allocation, QR output, and handshake status formatting.

## Project files

| File | Description |
| --- | --- |
| `wg0.py` | Windows client CLI and validation |
| `tunnel_manager.py` | Windows WireGuard service management |
| `config_parser.py` | WireGuard config parsing and editing |
| `keys.py` | X25519 key generation and derivation |
| `vps-setup.sh` | Linux VPS setup and device provisioning |
| `test_wg0.py` | Python client tests |
| `test_vps_setup.sh` | VPS setup script tests |

## Creator

Created by **Lord Eagle**.
GitHub: [@lordeagle-tech](https://github.com/lordeagle-tech)
