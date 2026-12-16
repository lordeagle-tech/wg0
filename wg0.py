"""wg0 - a small WireGuard client for Windows.

Ties the config parser and the tunnel manager together behind one CLI:

    python wg0.py show      wg0.conf     # parse + inspect, no changes
    python wg0.py validate  wg0.conf     # check for problems
    python wg0.py up        wg0.conf     # install + start (admin)
    python wg0.py down      wg0           # stop + remove (admin)
    python wg0.py status    [wg0]        # one tunnel, or all
    python wg0.py list                   # installed tunnels
    python wg0.py keygen                 # new private/public keypair
    python wg0.py pubkey    <private>    # derive public key
    python wg0.py psk                    # generate a preshared key
    python wg0.py full-tunnel <conf> <vps-ip> # set VPS endpoint + default routes/DNS
    python wg0.py endpoint  <conf> [host:port]   # show/set Endpoint (no connect)
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

# Allow running as `python wg0.py ...` from any directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config_parser import (  # noqa: E402
    WGConfig,
    parse_config,
    set_interface_dns,
    set_peer_allowed_ips,
    set_peer_endpoint,
)
from keys import generate_keypair, generate_preshared_key, public_from_private  # noqa: E402
from tunnel_manager import TunnelError, TunnelManager, is_admin  # noqa: E402

__version__ = "1.0.0"

# Windows policy values that stop DNS from leaking to non-tunnel adapters:
#   DisableSmartNameResolution=1  -> no Smart Multi-Homed Name Resolution
#   EnableMulticast=0             -> no LLMNR
# (path under HKLM, value name, DWORD value)
HARDEN_VALUES = [
    (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DisableSmartNameResolution", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast", 0),
]


def _relaunch_elevated(args: list[str]) -> int | None:
    """Re-run this script elevated via UAC.

    Returns the elevated child's exit code, or None if the user cancelled UAC.
    """
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", ctypes.c_ulong),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", ctypes.c_void_p),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", ctypes.c_void_p),
            ("dwHotKey", wintypes.DWORD),
            ("hIcon", ctypes.c_void_p),
            ("hProcess", wintypes.HANDLE),
        ]

    params = subprocess.list2cmdline([str(Path(__file__).resolve()), *args])
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = sys.executable
    sei.lpParameters = params
    sei.nShow = 1

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        return None  # UAC cancelled

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    try:
        kernel32.WaitForSingleObject(sei.hProcess, 0xFFFFFFFF)  # INFINITE
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        return int(code.value)
    finally:
        kernel32.CloseHandle(sei.hProcess)


def validate(cfg: WGConfig) -> list[str]:
    """Return a list of human-readable problems with *cfg* (empty if fine)."""
    problems: list[str] = []
    default_routes: set[int] = set()
    allowed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    dns_addresses: list[
        tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]
    ] = []

    if not cfg.interface.private_key:
        problems.append("interface is missing PrivateKey")
    if not cfg.interface.address:
        problems.append("interface has no Address")
    if not cfg.peers:
        problems.append("config has no [Peer] sections")

    for dns in cfg.interface.dns:
        try:
            dns_addresses.append((dns, ipaddress.ip_address(dns)))
        except ValueError:
            problems.append(f"interface DNS server is not a valid IP address: {dns!r}")

    for i, peer in enumerate(cfg.peers, start=1):
        if not peer.public_key:
            problems.append(f"peer {i} is missing PublicKey")
        if not peer.allowed_ips:
            problems.append(f"peer {i} has no AllowedIPs")
        if not peer.endpoint:
            problems.append(f"peer {i} has no Endpoint (it cannot initiate connections)")
        for allowed_ip in peer.allowed_ips:
            try:
                network = ipaddress.ip_network(allowed_ip, strict=False)
            except ValueError:
                problems.append(f"peer {i} has an invalid AllowedIPs entry: {allowed_ip!r}")
                continue
            allowed_networks.append(network)
            if network.prefixlen == 0:
                default_routes.add(network.version)

    if default_routes and not cfg.interface.dns:
        problems.append(
            "full-tunnel config has no DNS server; set DNS in [Interface] "
            "to keep DNS queries on the tunnel"
        )
    elif default_routes:
        for dns, address in dns_addresses:
            routed = any(
                address.version == network.version and address in network
                for network in allowed_networks
            )
            if not routed:
                problems.append(
                    f"interface DNS server {dns!r} is not routed through WireGuard"
                )
    if 4 in default_routes and 6 not in default_routes:
        problems.append(
            "full-tunnel config has no IPv6 default route; IPv6 traffic may bypass the tunnel"
        )

    seen: dict[str, int] = {}
    for i, peer in enumerate(cfg.peers, start=1):
        if peer.public_key:
            if peer.public_key in seen:
                problems.append(
                    f"peer {i} duplicates the PublicKey of peer {seen[peer.public_key]}"
                )
            else:
                seen[peer.public_key] = i

    return problems


def _print_config(cfg: WGConfig) -> None:
    itf = cfg.interface
    key = itf.private_key
    masked = f"{key[:4]}...{key[-4:]}" if len(key) > 8 else ("set" if key else "(none)")
    print(f"[Interface]  {cfg.name}")
    print(f"  PrivateKey     {masked}")
    print(f"  Address        {', '.join(itf.address) or '(none)'}")
    print(f"  DNS            {', '.join(itf.dns) or '(none)'}")
    print(f"  ListenPort     {itf.listen_port or '(default)'}")
    print(f"  MTU            {itf.mtu}")
    for i, peer in enumerate(cfg.peers, start=1):
        print(f"[Peer {i}]")
        print(f"  PublicKey      {peer.public_key or '(none)'}")
        print(f"  PresharedKey   {'set' if peer.preshared_key else '(none)'}")
        print(f"  AllowedIPs     {', '.join(peer.allowed_ips) or '(none)'}")
        print(f"  Endpoint       {peer.endpoint or '(none)'}")
        print(f"  Keepalive      {peer.persistent_keepalive or '(off)'}")


def _cmd_show(config: Path) -> int:
    cfg = parse_config(config)
    _print_config(cfg)
    problems = validate(cfg)
    if problems:
        print("\nWarnings:")
        for p in problems:
            print(f"  - {p}")
    return 0


def _cmd_validate(config: Path) -> int:
    cfg = parse_config(config)
    problems = validate(cfg)
    if not problems:
        print(f"{config.name}: OK")
        return 0
    print(f"{config.name}: {len(problems)} problem(s)")
    for p in problems:
        print(f"  - {p}")
    return 1


def _find_tailscale() -> str | None:
    found = shutil.which("tailscale")
    if found:
        return found
    for candidate in (
        Path(r"C:\Program Files\Tailscale\tailscale.exe"),
        Path(r"C:\Program Files (x86)\Tailscale\tailscale.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _tailscale_state_path(tunnel: str) -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA")
    root = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
    tunnel_id = sha256(tunnel.encode("utf-8")).hexdigest()[:16]
    return root / "wg0" / f"tailscale-{tunnel_id}.json"


def _tailscale_command(executable: str, *args: str) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TunnelError(f"could not run tailscale {' '.join(args)}: {exc}") from exc
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise TunnelError(
            f"tailscale {' '.join(args)} failed (exit {result.returncode})"
            + (f": {detail}" if detail else "")
        )
    return result


def _tailscale_is_online(executable: str) -> bool:
    result = _tailscale_command(executable, "status", "--json")
    try:
        status = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise TunnelError(f"tailscale status returned invalid JSON: {exc}") from exc
    online = status.get("Self", {}).get("Online")
    if not isinstance(online, bool):
        raise TunnelError("tailscale status did not include Self.Online")
    return online


def _is_full_tunnel(cfg: WGConfig) -> bool:
    for peer in cfg.peers:
        for allowed_ip in peer.allowed_ips:
            try:
                if ipaddress.ip_network(allowed_ip, strict=False).prefixlen == 0:
                    return True
            except ValueError:
                continue
    return False


def _pause_tailscale(tunnel: str) -> bool:
    state_path = _tailscale_state_path(tunnel)
    if state_path.exists():
        raise TunnelError(
            f"Tailscale restore state already exists for {tunnel}; disconnect that tunnel "
            "first so Tailscale can be restored"
        )
    executable = _find_tailscale()
    if not executable:
        return False
    if not _tailscale_is_online(executable):
        return False

    state_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = state_path.with_suffix(".tmp")
    temporary_path.write_text(
        json.dumps({"tunnel": tunnel, "was_online": True}),
        encoding="utf-8",
    )
    temporary_path.replace(state_path)
    try:
        _tailscale_command(executable, "down")
    except TunnelError as exc:
        try:
            _restore_tailscale(tunnel)
        except TunnelError as restore_error:
            raise TunnelError(
                f"{exc}; Tailscale may still be disconnected, and restore also failed: "
                f"{restore_error}"
            ) from exc
        raise
    print("Tailscale disconnected for the full-tunnel WireGuard profile.")
    return True


def _restore_tailscale(tunnel: str) -> None:
    state_path = _tailscale_state_path(tunnel)
    if not state_path.exists():
        return
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TunnelError(f"could not read Tailscale restore state: {exc}") from exc
    if state.get("tunnel") != tunnel or state.get("was_online") is not True:
        raise TunnelError("Tailscale restore state is invalid; refusing to change Tailscale")

    executable = _find_tailscale()
    if not executable:
        raise TunnelError("Tailscale was previously connected but its CLI is unavailable")
    if not _tailscale_is_online(executable):
        _tailscale_command(executable, "up")
        print("Tailscale reconnected because it was active before WireGuard.")
    state_path.unlink()


def _cmd_up(config: Path, dry_run: bool = False) -> int:
    cfg = parse_config(config)
    problems = validate(cfg)
    fatal = [
        p for p in problems
        if "missing PrivateKey" in p
        or "no [Peer]" in p
        or p.startswith("interface DNS server")
        or p.startswith("full-tunnel config has no DNS server")
        or p.startswith("full-tunnel config has no IPv6 default route")
    ]
    if fatal:
        print("Refusing to connect, config is incomplete:", file=sys.stderr)
        for p in fatal:
            print(f"  - {p}", file=sys.stderr)
        return 1

    manager = TunnelManager()
    if dry_run:
        print("would run:", subprocess.list2cmdline(manager.plan_connect(config)))
        return 0

    was_tailscale_online = _pause_tailscale(config.stem) if _is_full_tunnel(cfg) else False
    try:
        name = manager.connect(config)
    except (TunnelError, FileNotFoundError) as exc:
        if was_tailscale_online:
            try:
                _restore_tailscale(config.stem)
            except TunnelError as restore_error:
                raise TunnelError(
                    f"{exc}; also failed to restore Tailscale: {restore_error}"
                ) from exc
        raise
    print(f"connected: {name}")
    return 0


def _cmd_down(tunnel: str, dry_run: bool = False) -> int:
    manager = TunnelManager()
    if dry_run:
        print("would run:", subprocess.list2cmdline(manager.plan_disconnect(tunnel)))
        return 0

    manager.disconnect(tunnel)
    print(f"disconnected: {tunnel}")
    _restore_tailscale(tunnel)
    return 0


def _cmd_status(tunnel: str | None) -> int:
    manager = TunnelManager()
    targets = [tunnel] if tunnel else manager.list_tunnels()
    if not targets:
        print("no tunnels installed")
        return 0
    for name in targets:
        st = manager.status(name)
        state = st.state if st.installed else "not installed"
        print(f"{name}: {state}")
        if st.running:
            traffic = manager.show(name)
            if traffic:
                for line in traffic.splitlines():
                    print(f"  {line}")
    return 0


def _cmd_list() -> int:
    manager = TunnelManager()
    names = manager.list_tunnels()
    if not names:
        print("no tunnels installed")
        return 0
    for name in names:
        print(f"{name}\t{manager.status(name).state}")
    return 0


def _cmd_keygen() -> int:
    private, public = generate_keypair()
    print(f"PrivateKey = {private}")
    print(f"PublicKey  = {public}")
    return 0


def _cmd_pubkey(private: str) -> int:
    print(public_from_private(private))
    return 0


def _cmd_psk() -> int:
    print(generate_preshared_key())
    return 0


def _endpoint_port(endpoint: str) -> str | None:
    """Extract the port from ``host:port`` / ``[v6]:port`` (None if absent)."""
    if not endpoint:
        return None
    if endpoint.startswith("["):
        after = endpoint.partition("]")[2]
        return after[1:] if after.startswith(":") else None
    host, sep, port = endpoint.rpartition(":")
    if sep and host and ":" not in host and port.isdigit():
        return port
    return None


def normalize_endpoint(value: str, existing: str = "") -> str:
    """Turn ``host`` / ``host:port`` / ``[v6]:port`` into a WireGuard endpoint."""
    value = value.strip()
    if not value:
        raise ValueError("endpoint cannot be empty")
    if value.startswith("["):  # already [v6]:port (or [v6])
        return value if "]:" in value else f"{value}:{_endpoint_port(existing) or '51820'}"
    if value.count(":") > 1:  # bare IPv6 address
        port = _endpoint_port(existing) or "51820"
        return f"[{value}]:{port}"
    if ":" in value:  # host:port
        return value
    port = _endpoint_port(existing) or "51820"
    return f"{value}:{port}"


def normalize_vps_endpoint(value: str, existing: str = "") -> str:
    """Normalize an IP endpoint and reject hostnames or invalid ports."""
    endpoint = normalize_endpoint(value, existing)
    if endpoint.startswith("["):
        host, sep, suffix = endpoint[1:].partition("]")
        if not sep or not suffix.startswith(":"):
            raise ValueError("invalid IPv6 VPS endpoint")
        port = suffix[1:]
    else:
        host, sep, port = endpoint.rpartition(":")
        if not sep:
            raise ValueError("VPS endpoint must include an IP address")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("full-tunnel setup requires the VPS IP address, not a hostname") from None
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("VPS endpoint port must be between 1 and 65535")
    return endpoint


def _cmd_full_tunnel(
    config: Path,
    vps_ip: str,
    dns_value: str | None,
    peer: int,
    dry_run: bool,
) -> int:
    text = config.read_text(encoding="utf-8")
    cfg = parse_config(config)
    if peer < 1 or peer > len(cfg.peers):
        raise ValueError(f"config has {len(cfg.peers)} peer(s); no peer {peer}")
    other_routes = [
        index + 1
        for index, item in enumerate(cfg.peers)
        if index != peer - 1 and item.allowed_ips
    ]
    if other_routes:
        raise ValueError(
            "cannot guarantee full-tunnel routing while other peers have AllowedIPs: "
            + ", ".join(map(str, other_routes))
        )

    endpoint = normalize_vps_endpoint(vps_ip, cfg.peers[peer - 1].endpoint)
    if dns_value is None:
        dns_servers = cfg.interface.dns or ["1.1.1.1", "1.0.0.1"]
    else:
        dns_servers = [server.strip() for server in dns_value.split(",") if server.strip()]
    if not dns_servers:
        raise ValueError("at least one DNS server is required")
    for server in dns_servers:
        try:
            ipaddress.ip_address(server)
        except ValueError:
            raise ValueError(f"DNS server must be an IP address: {server!r}") from None

    updated = set_peer_endpoint(text, endpoint, peer)
    updated = set_peer_allowed_ips(updated, ["0.0.0.0/0", "::/0"], peer)
    updated = set_interface_dns(updated, dns_servers)
    if dry_run:
        print(updated, end="")
    else:
        config.write_text(updated, encoding="utf-8")
        print(f"configured {config.name} for full-tunnel routing via {endpoint}")
        print(
            "IPv6 is routed into the tunnel; the VPS must support IPv6 forwarding "
            "for IPv6 internet access."
        )
        print("Reconnect the tunnel for the new routes and DNS settings to take effect.")
    return 0


def _cmd_endpoint(config: Path, value: str | None, peer: int, dry_run: bool) -> int:
    text = config.read_text(encoding="utf-8")
    cfg = parse_config(config)
    if peer < 1 or peer > len(cfg.peers):
        print(f"error: config has {len(cfg.peers)} peer(s); no peer {peer}", file=sys.stderr)
        return 1

    if value is None:
        print(cfg.peers[peer - 1].endpoint or "(none)")
        return 0

    new_endpoint = normalize_endpoint(value, cfg.peers[peer - 1].endpoint)
    updated = set_peer_endpoint(text, new_endpoint, peer)
    if dry_run:
        print(updated, end="")
    else:
        config.write_text(updated, encoding="utf-8")
        print(f"peer {peer} Endpoint -> {new_endpoint}")
    return 0


def main(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="wg0",
        description="Small WireGuard client for Windows (wrap the official client).",
    )
    parser.add_argument("--version", action="version", version=f"wg0 {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_show = sub.add_parser("show", help="parse and inspect a config file")
    p_show.add_argument("config", type=Path)

    p_val = sub.add_parser("validate", help="check a config file for problems")
    p_val.add_argument("config", type=Path)

    p_up = sub.add_parser("up", help="install and start a tunnel (admin)")
    p_up.add_argument("config", type=Path)
    p_up.add_argument("--dry-run", action="store_true", help="print the command only")

    p_down = sub.add_parser("down", help="stop and remove a tunnel (admin)")
    p_down.add_argument("tunnel")
    p_down.add_argument("--dry-run", action="store_true", help="print the command only")

    p_status = sub.add_parser("status", help="show one tunnel or all")
    p_status.add_argument("tunnel", nargs="?")

    sub.add_parser("list", help="list installed tunnels")

    sub.add_parser("keygen", help="generate a new private/public keypair")

    p_pubkey = sub.add_parser("pubkey", help="derive the public key from a private key")
    p_pubkey.add_argument("private_key")

    sub.add_parser("psk", help="generate a preshared key")

    p_ft = sub.add_parser(
        "full-tunnel",
        help="set a peer endpoint, full-tunnel routes and tunnel DNS",
    )
    p_ft.add_argument("config", type=Path)
    p_ft.add_argument("vps_ip", help="numeric VPS IP, optionally with :port or [IPv6]:port")
    p_ft.add_argument("--peer", type=int, default=1, help="peer number (default 1)")
    p_ft.add_argument("--dns", help="comma-separated DNS IPs (default: existing or 1.1.1.1, 1.0.0.1)")
    p_ft.add_argument("--dry-run", action="store_true", help="print result, don't write")

    p_ep = sub.add_parser(
        "endpoint",
        help="show or set a peer's Endpoint (config only, never connects)",
    )
    p_ep.add_argument("config", type=Path)
    p_ep.add_argument("value", nargs="?", help="host, host:port, or [v6]:port")
    p_ep.add_argument("--peer", type=int, default=1, help="peer number (default 1)")
    p_ep.add_argument("--dry-run", action="store_true", help="print result, don't write")

    args = parser.parse_args(argv)

    # up/down need Administrator; re-launch ourselves elevated via UAC if needed.
    needs_admin = args.command in ("up", "down") and not getattr(args, "dry_run", False)
    if needs_admin and not is_admin():
        print("Requesting administrator privileges (approve the UAC prompt)...", file=sys.stderr)
        code = _relaunch_elevated(argv)
        if code is None:
            print("error: administrator privileges are required.", file=sys.stderr)
            return 1
        return code

    try:
        if args.command == "show":
            return _cmd_show(args.config)
        if args.command == "validate":
            return _cmd_validate(args.config)
        if args.command == "up":
            return _cmd_up(args.config, args.dry_run)
        if args.command == "down":
            return _cmd_down(args.tunnel, args.dry_run)
        if args.command == "status":
            return _cmd_status(args.tunnel)
        if args.command == "list":
            return _cmd_list()
        if args.command == "keygen":
            return _cmd_keygen()
        if args.command == "pubkey":
            return _cmd_pubkey(args.private_key)
        if args.command == "psk":
            return _cmd_psk()
        if args.command == "full-tunnel":
            return _cmd_full_tunnel(
                args.config, args.vps_ip, args.dns, args.peer, args.dry_run
            )
        if args.command == "endpoint":
            return _cmd_endpoint(args.config, args.value, args.peer, args.dry_run)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (TunnelError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
