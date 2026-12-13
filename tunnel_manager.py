"""Manage WireGuard tunnels on Windows via the official WireGuard client.

The official Windows client (``wireguard.exe``) installs each tunnel as a
Windows service. This module wraps that model:

    connect/up    -> wireguard.exe /installtunnelservice <config.conf>
    disconnect/down -> wireguard.exe /uninstalltunnelservice <tunnel-name>

It also reports tunnel state and traffic using ``wg.exe`` and the Windows
service control APIs. Commands that change state require an elevated
(Administrator) shell; ``connect``/``disconnect`` check for this up front.
"""

from __future__ import annotations

import ctypes
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# Service instances are named "WireGuardTunnel$<tunnel>" by the WireGuard client.
SERVICE_PREFIX = "WireGuardTunnel$"

DEFAULT_WIREGUARD_PATHS = (
    Path(r"C:\Program Files\WireGuard\wireguard.exe"),
    Path(r"C:\Program Files (x86)\WireGuard\wireguard.exe"),
)


class TunnelError(RuntimeError):
    """Raised when a WireGuard operation fails."""


class WireGuardNotFound(TunnelError):
    """Raised when the WireGuard tools cannot be located."""


@dataclass
class TunnelStatus:
    name: str
    installed: bool
    running: bool
    state: str = "unknown"

    def __bool__(self) -> bool:
        return self.running


# Windows service state codes.
_STATE_NAMES = {
    1: "stopped",
    2: "start-pending",
    3: "stop-pending",
    4: "running",
    5: "continue-pending",
    6: "pause-pending",
    7: "paused",
}

_SC_MANAGER_CONNECT = 0x0001
_SC_QUERY_STATUS = 0x0004


class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
    ]


def _advapi32() -> ctypes.WinDLL:
    """Return advapi32 with 64-bit-safe prototypes (handles must not be truncated)."""
    from ctypes import wintypes

    lib = ctypes.WinDLL("advapi32", use_last_error=True)
    lib.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    lib.OpenSCManagerW.restype = wintypes.HANDLE
    lib.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    lib.OpenServiceW.restype = wintypes.HANDLE
    lib.QueryServiceStatus.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_SERVICE_STATUS),
    ]
    lib.QueryServiceStatus.restype = wintypes.BOOL
    lib.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    lib.CloseServiceHandle.restype = wintypes.BOOL
    return lib


def is_admin() -> bool:
    """Return True if the current process has Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _require_windows() -> None:
    if sys.platform != "win32":
        raise TunnelError(
            f"WireGuard tunnel management is Windows-only (running on {sys.platform})."
        )


def find_wireguard(explicit: str | Path | None = None) -> Path:
    """Locate ``wireguard.exe`` on PATH or in its default install dirs."""
    if explicit:
        return Path(explicit)
    found = shutil.which("wireguard")
    if found:
        return Path(found)
    for candidate in DEFAULT_WIREGUARD_PATHS:
        if candidate.exists():
            return candidate
    raise WireGuardNotFound(
        "Could not find wireguard.exe. Install the WireGuard client for Windows "
        "from https://www.wireguard.com/install/ or set it explicitly."
    )


def find_wg(explicit: str | Path | None = None) -> Path | None:
    """Locate ``wg.exe`` (used only for status/traffic), or return None."""
    if explicit:
        return Path(explicit)
    found = shutil.which("wg")
    if found:
        return Path(found)
    for candidate in DEFAULT_WIREGUARD_PATHS:
        wg = candidate.with_name("wg.exe")
        if wg.exists():
            return wg
    return None


def service_name(tunnel: str) -> str:
    """Return the Windows service name for a tunnel."""
    return f"{SERVICE_PREFIX}{tunnel}"


def _query_service_state(name: str) -> int | None:
    """Return the Windows service state code, or None if not installed."""
    advapi32 = _advapi32()
    scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
    if not scm:
        raise TunnelError("Could not open the Windows service manager (are you admin?)")
    try:
        handle = advapi32.OpenServiceW(scm, service_name(name), _SC_QUERY_STATUS)
        if not handle:
            return None
        try:
            status = _SERVICE_STATUS()
            if not advapi32.QueryServiceStatus(handle, ctypes.byref(status)):
                return None
            return int(status.dwCurrentState)
        finally:
            advapi32.CloseServiceHandle(handle)
    finally:
        advapi32.CloseServiceHandle(scm)


def _list_tunnel_names() -> list[str]:
    """List installed tunnel names by scanning the services registry key."""
    import winreg

    names: list[str] = []
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services",
        )
    except OSError as exc:
        raise TunnelError(f"Could not read installed services: {exc}") from exc
    try:
        index = 0
        while True:
            try:
                sub = winreg.EnumKey(key, index)
            except OSError:
                break
            index += 1
            if sub.startswith(SERVICE_PREFIX):
                names.append(sub[len(SERVICE_PREFIX):])
    finally:
        winreg.CloseKey(key)
    return sorted(names)


class TunnelManager:
    """Install, start, stop and inspect WireGuard tunnels on Windows."""

    def __init__(
        self,
        wireguard_exe: str | Path | None = None,
        wg_exe: str | Path | None = None,
    ) -> None:
        self._wireguard_exe = Path(wireguard_exe) if wireguard_exe else None
        self._wg_exe = Path(wg_exe) if wg_exe else None

    # -- lazily resolved tool paths -------------------------------------

    @property
    def wireguard_exe(self) -> Path:
        if self._wireguard_exe is None:
            self._wireguard_exe = find_wireguard()
        return self._wireguard_exe

    @property
    def wg_exe(self) -> Path | None:
        if self._wg_exe is None:
            self._wg_exe = find_wg()
        return self._wg_exe

    def _exe_or_name(self) -> str:
        """Resolved wireguard.exe path, or the bare name if not installed."""
        try:
            return str(self.wireguard_exe)
        except WireGuardNotFound:
            return "wireguard.exe"

    # -- command planning (no side effects, works without admin) ---------

    def plan_connect(self, config_path: str | Path) -> list[str]:
        """Return the exact command ``connect`` would run."""
        return [
            self._exe_or_name(),
            "/installtunnelservice",
            str(Path(config_path).resolve()),
        ]

    def plan_disconnect(self, tunnel: str) -> list[str]:
        """Return the exact command ``disconnect`` would run."""
        return [self._exe_or_name(), "/uninstalltunnelservice", tunnel]

    # -- low-level helpers ----------------------------------------------

    def _run(self, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        _require_windows()
        proc = subprocess.run(
            [str(a) for a in args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if check and proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise TunnelError(
                f"{Path(args[0]).name} failed (exit {proc.returncode})"
                + (f": {detail}" if detail else "")
            )
        return proc

    def _require_admin(self) -> None:
        if not is_admin():
            raise TunnelError(
                "This operation requires Administrator privileges. "
                "Re-run your shell as Administrator."
            )

    # -- state-changing operations --------------------------------------

    def connect(self, config_path: str | Path) -> str:
        """Install and start the tunnel described by *config_path*.

        Returns the tunnel name (the config file's stem).
        """
        self._require_admin()
        _require_windows()
        config_path = Path(config_path).resolve()
        if not config_path.is_file():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        if config_path.suffix.lower() != ".conf":
            raise TunnelError(f"Expected a .conf file, got {config_path.name!r}")

        self._run(self.plan_connect(config_path))
        return config_path.stem

    # alias: the "up" verb maps naturally to connecting
    up = connect

    def disconnect(self, tunnel: str, *, missing_ok: bool = False) -> None:
        """Stop and remove the installed tunnel named *tunnel*."""
        self._require_admin()
        _require_windows()
        state = _query_service_state(tunnel)
        if state is None:
            if missing_ok:
                return
            raise TunnelError(f"Tunnel {tunnel!r} is not installed.")
        self._run(self.plan_disconnect(tunnel))

    # alias: the "down" verb maps naturally to disconnecting
    down = disconnect

    # -- inspection -----------------------------------------------------

    def status(self, tunnel: str) -> TunnelStatus:
        state = _query_service_state(tunnel)
        if state is None:
            return TunnelStatus(name=tunnel, installed=False, running=False, state="not-installed")
        return TunnelStatus(
            name=tunnel,
            installed=True,
            running=state == 4,
            state=_STATE_NAMES.get(state, f"unknown({state})"),
        )

    def is_running(self, tunnel: str) -> bool:
        return self.status(tunnel).running

    def list_tunnels(self) -> list[str]:
        _require_windows()
        return _list_tunnel_names()

    def show(self, tunnel: str) -> str:
        """Return ``wg show <tunnel>`` output, or an empty string if unavailable."""
        _require_windows()
        wg = self.wg_exe
        if wg is None:
            return ""
        proc = self._run([wg, "show", tunnel], check=False)
        return (proc.stdout or "").strip()

    def statuses(self) -> list[TunnelStatus]:
        return [self.status(name) for name in self.list_tunnels()]


def _main(argv: list[str]) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="tunnel_manager",
        description="Connect, disconnect and inspect WireGuard tunnels on Windows.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("up", help="install and start a tunnel from a .conf file")
    p_up.add_argument("config", type=Path)

    p_down = sub.add_parser("down", help="stop and remove a tunnel")
    p_down.add_argument("tunnel")
    p_down.add_argument("--missing-ok", action="store_true")

    p_status = sub.add_parser("status", help="show one tunnel's state")
    p_status.add_argument("tunnel")

    sub.add_parser("list", help="list installed tunnels")

    args = parser.parse_args(argv)
    manager = TunnelManager()

    try:
        if args.command == "up":
            name = manager.connect(args.config)
            print(f"connected: {name}")
        elif args.command == "down":
            manager.disconnect(args.tunnel, missing_ok=args.missing_ok)
            print(f"disconnected: {args.tunnel}")
        elif args.command == "status":
            st = manager.status(args.tunnel)
            state = st.state if st.installed else "not installed"
            print(f"{st.name}: {state}")
        elif args.command == "list":
            for st in manager.statuses():
                print(f"{st.name}\t{st.state}")
    except (TunnelError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
