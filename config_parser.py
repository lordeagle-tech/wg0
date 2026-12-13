"""Parser for WireGuard (.conf) configuration files.

Supports the standard wg-quick style format:

    [Interface]
    PrivateKey = ...
    Address = 10.0.0.2/32, fd00::2/128
    DNS = 1.1.1.1
    ListenPort = 51820
    MTU = 1420

    [Peer]
    PublicKey = ...
    PresharedKey = ...
    AllowedIPs = 0.0.0.0/0, ::/0
    Endpoint = vpn.example.com:51820
    PersistentKeepalive = 25
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Peer:
    public_key: str = ""
    preshared_key: str = ""
    allowed_ips: list[str] = field(default_factory=list)
    endpoint: str = ""
    persistent_keepalive: int = 0


@dataclass
class Interface:
    private_key: str = ""
    address: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    listen_port: int = 0
    mtu: int = 1420


@dataclass
class WGConfig:
    interface: Interface
    peers: list[Peer] = field(default_factory=list)
    name: str = ""


# Strip inline comments: everything after '#' or ';' is ignored.
_COMMENT_RE = re.compile(r"[#;]")


def _split_list(value: str) -> list[str]:
    """Split a comma-separated Address/DNS/AllowedIPs value."""
    return [part.strip() for part in value.split(",") if part.strip()]


def _to_int(value: str, *, field_name: str, path: Path, lineno: int) -> int:
    try:
        return int(value, 10)
    except ValueError:
        raise ValueError(
            f"{path}:{lineno}: invalid integer for {field_name}: {value!r}"
        ) from None


def parse_config(path: str | Path) -> WGConfig:
    """Parse a WireGuard config file at *path* into a :class:`WGConfig`."""
    path = Path(path)
    cfg = WGConfig(interface=Interface(), name=path.stem)

    # `current` is the Interface or Peer that following key/value pairs apply to.
    current: Interface | Peer | None = None

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        # Drop comments, then surrounding whitespace.
        line = _COMMENT_RE.split(raw, maxsplit=1)[0].strip()
        if not line:
            continue

        if line.lower() == "[interface]":
            current = cfg.interface
            continue

        if line.lower() == "[peer]":
            current = Peer()
            cfg.peers.append(current)
            continue

        if "=" not in line:
            raise ValueError(f"{path}:{lineno}: expected 'Key = Value', got {raw!r}")

        if current is None:
            raise ValueError(
                f"{path}:{lineno}: key/value outside of [Interface] or [Peer] section"
            )

        key, value = (part.strip() for part in line.split("=", 1))
        key = key.lower()

        if isinstance(current, Interface):
            if key == "privatekey":
                current.private_key = value
            elif key == "address":
                current.address = _split_list(value)
            elif key == "dns":
                current.dns = _split_list(value)
            elif key == "listenport":
                current.listen_port = _to_int(
                    value, field_name="ListenPort", path=path, lineno=lineno
                )
            elif key == "mtu":
                current.mtu = _to_int(value, field_name="MTU", path=path, lineno=lineno)
            # Unknown interface keys (e.g. Table, PostUp, SaveConfig) are ignored.
        else:  # current is a Peer
            if key == "publickey":
                current.public_key = value
            elif key == "presharedkey":
                current.preshared_key = value
            elif key == "allowedips":
                current.allowed_ips = _split_list(value)
            elif key == "endpoint":
                current.endpoint = value
            elif key == "persistentkeepalive":
                current.persistent_keepalive = _to_int(
                    value,
                    field_name="PersistentKeepalive",
                    path=path,
                    lineno=lineno,
                )
            # Unknown peer keys are ignored.

    return cfg


def _set_peer_value(text: str, key: str, value: str, peer_index: int) -> str:
    if peer_index < 1:
        raise ValueError("peer_index must be >= 1")

    newline = "\r\n" if "\r\n" in text else "\n"
    trailing = "\n" if text.endswith("\n") else ""
    lines = text.splitlines()

    peer_starts = [i for i, line in enumerate(lines) if line.strip().lower() == "[peer]"]
    if peer_index > len(peer_starts):
        raise ValueError(
            f"config has {len(peer_starts)} peer section(s); no peer {peer_index}"
        )

    start = peer_starts[peer_index - 1] + 1
    end = peer_starts[peer_index] if peer_index < len(peer_starts) else len(lines)
    # Stop at any non-[Peer] section header that follows.
    for i in range(start, end):
        stripped = lines[i].strip()
        if stripped.startswith("[") and stripped.lower() != "[peer]":
            end = i
            break

    option_line = None
    for i in range(start, end):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if "=" in stripped and stripped.split("=", 1)[0].strip().lower() == key.lower():
            option_line = i
            break

    replacement = f"{key} = {value}"
    if option_line is not None:
        lines[option_line] = replacement
    else:
        insert_at = end
        while insert_at > start and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        lines.insert(insert_at, replacement)

    return newline.join(lines) + trailing


def set_peer_endpoint(text: str, endpoint: str, peer_index: int = 1) -> str:
    """Return *text* with the ``Endpoint`` of peer *peer_index* set to *endpoint*."""
    return _set_peer_value(text, "Endpoint", endpoint, peer_index)


def set_peer_allowed_ips(text: str, allowed_ips: list[str], peer_index: int = 1) -> str:
    """Return *text* with the ``AllowedIPs`` of peer *peer_index* replaced."""
    return _set_peer_value(text, "AllowedIPs", ", ".join(allowed_ips), peer_index)


def set_interface_dns(text: str, servers: list[str]) -> str:
    """Return *text* with the ``[Interface]`` ``DNS`` line set to *servers*.

    Inserts the line if missing; updates it in place otherwise. Preserves all
    other lines, comments, and line endings. Does not connect or touch keys.
    """
    servers = [s.strip() for s in servers if s.strip()]
    if not servers:
        raise ValueError("at least one DNS server is required")

    newline = "\r\n" if "\r\n" in text else "\n"
    trailing = "\n" if text.endswith("\n") else ""
    lines = text.splitlines()

    header = next(
        (i for i, line in enumerate(lines) if line.strip().lower() == "[interface]"),
        None,
    )
    if header is None:
        raise ValueError("config has no [Interface] section")

    start = header + 1
    end = len(lines)
    for i in range(start, len(lines)):
        stripped = lines[i].strip()
        if stripped.startswith("[") and stripped.lower() != "[interface]":
            end = i
            break

    dns_line = None
    for i in range(start, end):
        stripped = lines[i].strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if "=" in stripped and stripped.split("=", 1)[0].strip().lower() == "dns":
            dns_line = i
            break

    replacement = f"DNS = {', '.join(servers)}"
    if dns_line is not None:
        lines[dns_line] = replacement
    else:
        insert_at = end
        while insert_at > start and lines[insert_at - 1].strip() == "":
            insert_at -= 1
        lines.insert(insert_at, replacement)

    return newline.join(lines) + trailing


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print(f"usage: python {Path(sys.argv[0]).name} <config.conf>", file=sys.stderr)
        raise SystemExit(2)

    config = parse_config(sys.argv[1])
    print(f"interface: {config.name}")
    print(f"  private_key: {config.interface.private_key or '(none)'}")
    print(f"  address:     {', '.join(config.interface.address) or '(none)'}")
    print(f"  dns:         {', '.join(config.interface.dns) or '(none)'}")
    print(f"  listen_port: {config.interface.listen_port}")
    print(f"  mtu:         {config.interface.mtu}")
    for i, peer in enumerate(config.peers, start=1):
        print(f"peer {i}:")
        print(f"  public_key:  {peer.public_key or '(none)'}")
        print(f"  endpoint:    {peer.endpoint or '(none)'}")
        print(f"  allowed_ips: {', '.join(peer.allowed_ips) or '(none)'}")
        print(f"  keepalive:   {peer.persistent_keepalive}")
