"""Tests for the wg0 client. Run with: python -m unittest -v

Covers the parts that can be verified without the WireGuard driver or admin
rights: config parsing, validation, key generation (RFC vectors), command
planning, and tunnel control logic with the OS/subprocess calls mocked.
"""

from __future__ import annotations

import base64
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import config_parser
import keys
import tunnel_manager as tm
import wg0

GOOD_CONF = """\
[Interface]
PrivateKey = aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Qga2V5IQ==
Address = 10.0.0.2/32, fd00::2/128
DNS = 1.1.1.1, 8.8.8.8
ListenPort = 51820
MTU = 1380

[Peer]
PublicKey = cGVlciBwdWJsaWMga2V5IGhlcmUgISEhISEhISE=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
"""


def write_conf(text: str, name: str = "wg0.conf") -> Path:
    tmp = Path(tempfile.mkdtemp()) / name
    tmp.write_text(text, encoding="utf-8")
    return tmp


class TestConfigParser(unittest.TestCase):
    def test_parses_interface_and_peer(self):
        cfg = config_parser.parse_config(write_conf(GOOD_CONF))
        self.assertEqual(cfg.name, "wg0")
        self.assertEqual(cfg.interface.address, ["10.0.0.2/32", "fd00::2/128"])
        self.assertEqual(cfg.interface.dns, ["1.1.1.1", "8.8.8.8"])
        self.assertEqual(cfg.interface.listen_port, 51820)
        self.assertEqual(cfg.interface.mtu, 1380)
        self.assertEqual(len(cfg.peers), 1)
        self.assertEqual(cfg.peers[0].allowed_ips, ["0.0.0.0/0", "::/0"])
        self.assertEqual(cfg.peers[0].endpoint, "vpn.example.com:51820")
        self.assertEqual(cfg.peers[0].persistent_keepalive, 25)

    def test_multiple_peers(self):
        text = (
            "[Interface]\nPrivateKey = k\n\n"
            "[Peer]\nPublicKey = a\nAllowedIPs = 1.0.0.0/8\n\n"
            "[Peer]\nPublicKey = b\nAllowedIPs = 2.0.0.0/8\n"
        )
        cfg = config_parser.parse_config(write_conf(text))
        self.assertEqual([p.public_key for p in cfg.peers], ["a", "b"])

    def test_inline_comments_and_case(self):
        text = "[interface]\nprivatekey = k  # note\naddress = 10.0.0.1/32 ; c\n"
        cfg = config_parser.parse_config(write_conf(text))
        self.assertEqual(cfg.interface.private_key, "k")
        self.assertEqual(cfg.interface.address, ["10.0.0.1/32"])

    def test_invalid_number_reports_line(self):
        text = "[Interface]\nMTU = not-a-number\n"
        with self.assertRaises(ValueError):
            config_parser.parse_config(write_conf(text))

    def test_key_outside_section_errors(self):
        with self.assertRaises(ValueError):
            config_parser.parse_config(write_conf("PrivateKey = k\n"))


class TestSetEndpoint(unittest.TestCase):
    CONF = (
        "[Interface]\n"
        "PrivateKey = abc\n"
        "Address = 10.0.0.2/24\n\n"
        "[Peer]\n"
        "PublicKey = peer1\n"
        "AllowedIPs = 0.0.0.0/0\n"
        "Endpoint = old.example.com:51820\n"
    )

    def test_replaces_existing_endpoint(self):
        out = config_parser.set_peer_endpoint(self.CONF, "1.2.3.4:51999")
        self.assertIn("Endpoint = 1.2.3.4:51999", out)
        self.assertNotIn("old.example.com", out)
        self.assertIn("PublicKey = peer1", out)  # untouched

    def test_inserts_endpoint_when_missing(self):
        text = "[Interface]\nPrivateKey = k\n\n[Peer]\nPublicKey = p\nAllowedIPs = 1.0.0.0/8\n"
        out = config_parser.set_peer_endpoint(text, "9.9.9.9:51820")
        self.assertIn("Endpoint = 9.9.9.9:51820", out)
        # inserted inside the peer block, after AllowedIPs
        self.assertLess(out.index("AllowedIPs"), out.index("Endpoint"))

    def test_targets_second_peer(self):
        text = (
            "[Interface]\nPrivateKey = k\n\n"
            "[Peer]\nPublicKey = a\nEndpoint = a:1\n\n"
            "[Peer]\nPublicKey = b\nEndpoint = b:2\n"
        )
        out = config_parser.set_peer_endpoint(text, "new:3", peer_index=2)
        self.assertIn("Endpoint = a:1", out)   # peer 1 unchanged
        self.assertIn("Endpoint = new:3", out)  # peer 2 changed
        self.assertNotIn("Endpoint = b:2", out)

    def test_out_of_range_peer_errors(self):
        with self.assertRaises(ValueError):
            config_parser.set_peer_endpoint(self.CONF, "x:1", peer_index=5)

    def test_preserves_crlf(self):
        crlf = self.CONF.replace("\n", "\r\n")
        out = config_parser.set_peer_endpoint(crlf, "1.2.3.4:51999")
        self.assertIn("\r\n", out)

    def test_normalize_endpoint(self):
        self.assertEqual(wg0.normalize_endpoint("1.2.3.4"), "1.2.3.4:51820")
        self.assertEqual(wg0.normalize_endpoint("vpn.example.com:1234"), "vpn.example.com:1234")
        self.assertEqual(wg0.normalize_endpoint("vpn.example.com", "old:7777"), "vpn.example.com:7777")
        self.assertEqual(wg0.normalize_endpoint("2001:db8::1"), "[2001:db8::1]:51820")
        self.assertEqual(wg0.normalize_endpoint("[2001:db8::1]:1234"), "[2001:db8::1]:1234")

    def test_normalize_vps_endpoint_requires_ip(self):
        self.assertEqual(
            wg0.normalize_vps_endpoint("203.0.113.9"),
            "203.0.113.9:51820",
        )
        self.assertEqual(
            wg0.normalize_vps_endpoint("2001:db8::1"),
            "[2001:db8::1]:51820",
        )
        with self.assertRaisesRegex(ValueError, "VPS IP address"):
            wg0.normalize_vps_endpoint("vpn.example.com")
        with self.assertRaisesRegex(ValueError, "port"):
            wg0.normalize_vps_endpoint("203.0.113.9:70000")


class TestFullTunnelSetup(unittest.TestCase):
    CONF = (
        "[Interface]\n"
        "PrivateKey = private\n"
        "Address = 10.66.66.2/24\n\n"
        "[Peer]\n"
        "PublicKey = server\n"
        "AllowedIPs = 10.66.66.0/24\n"
        "Endpoint = old.example.com:51820\n"
    )

    def test_sets_vps_ip_full_routes_and_default_dns(self):
        config = write_conf(self.CONF)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(
                wg0._cmd_full_tunnel(config, "203.0.113.9", None, 1, False),
                0,
            )
        cfg = config_parser.parse_config(config)
        self.assertEqual(cfg.peers[0].endpoint, "203.0.113.9:51820")
        self.assertEqual(cfg.peers[0].allowed_ips, ["0.0.0.0/0", "::/0"])
        self.assertEqual(cfg.interface.dns, ["1.1.1.1", "1.0.0.1"])

    def test_dry_run_preserves_config_and_accepts_dns_override(self):
        config = write_conf(self.CONF)
        original = config.read_text(encoding="utf-8")
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(
                wg0._cmd_full_tunnel(
                    config, "203.0.113.9:51821", "9.9.9.9, 149.112.112.112", 1, True
                ),
                0,
            )
        self.assertEqual(config.read_text(encoding="utf-8"), original)
        self.assertIn("Endpoint = 203.0.113.9:51821", output.getvalue())
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0", output.getvalue())
        self.assertIn("DNS = 9.9.9.9, 149.112.112.112", output.getvalue())

    def test_refuses_other_peer_routes_that_can_override_vps_routes(self):
        config = write_conf(
            self.CONF + "\n[Peer]\nPublicKey = other\nAllowedIPs = 192.0.2.0/24\n"
        )
        with self.assertRaisesRegex(ValueError, "other peers have AllowedIPs"):
            wg0._cmd_full_tunnel(config, "203.0.113.9", None, 1, True)


class TestTailscaleCoordination(unittest.TestCase):
    def test_detects_full_tunnel_routes(self):
        self.assertTrue(wg0._is_full_tunnel(config_parser.parse_config(write_conf(GOOD_CONF))))
        partial = config_parser.parse_config(
            write_conf(
                "[Interface]\nPrivateKey = key\nAddress = 10.0.0.2/32\n"
                "[Peer]\nPublicKey = peer\nAllowedIPs = 10.0.0.0/8\n"
                "Endpoint = 192.0.2.1:51820\n"
            )
        )
        self.assertFalse(wg0._is_full_tunnel(partial))

    def test_pauses_and_restores_only_previously_online_tailscale(self):
        with tempfile.TemporaryDirectory() as local_app_data:
            with mock.patch.dict("os.environ", {"LOCALAPPDATA": local_app_data}), \
                 mock.patch.object(wg0, "_find_tailscale", return_value="tailscale.exe"), \
                 mock.patch.object(wg0, "_tailscale_is_online", side_effect=[True, False]), \
                 mock.patch.object(wg0, "_tailscale_command") as command, \
                 redirect_stdout(io.StringIO()):
                self.assertTrue(wg0._pause_tailscale("wg0"))
                state_path = wg0._tailscale_state_path("wg0")
                self.assertTrue(state_path.is_file())
                wg0._restore_tailscale("wg0")
                self.assertFalse(state_path.exists())
            self.assertEqual(
                [call.args[1:] for call in command.call_args_list],
                [("down",), ("up",)],
            )

    def test_full_tunnel_up_pauses_tailscale_before_connect(self):
        config = write_conf(GOOD_CONF)
        manager = mock.Mock()
        manager.connect.return_value = config.stem
        with mock.patch.object(wg0, "TunnelManager", return_value=manager), \
             mock.patch.object(wg0, "_pause_tailscale", return_value=True) as pause, \
             redirect_stdout(io.StringIO()):
            self.assertEqual(wg0._cmd_up(config), 0)
        pause.assert_called_once_with(config.stem)
        manager.connect.assert_called_once_with(config)

    def test_restores_tailscale_if_wireguard_connect_fails(self):
        config = write_conf(GOOD_CONF)
        manager = mock.Mock()
        manager.connect.side_effect = tm.TunnelError("WireGuard failed")
        with mock.patch.object(wg0, "TunnelManager", return_value=manager), \
             mock.patch.object(wg0, "_pause_tailscale", return_value=True), \
             mock.patch.object(wg0, "_restore_tailscale") as restore, \
             redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(tm.TunnelError, "WireGuard failed"):
                wg0._cmd_up(config)
        restore.assert_called_once_with(config.stem)


class TestKeys(unittest.TestCase):
    def test_rfc7748_vectors(self):
        base = b"\x09" + b"\x00" * 31
        vectors = [
            ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
             "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
            ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
             "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
        ]
        for priv_hex, pub_hex in vectors:
            got = keys.x25519(bytes.fromhex(priv_hex), base).hex()
            self.assertEqual(got, pub_hex)

    def test_generated_key_is_clamped_and_roundtrips(self):
        priv, pub = keys.generate_keypair()
        raw = base64.b64decode(priv)
        self.assertEqual(len(raw), 32)
        self.assertEqual(raw[0] & 7, 0)
        self.assertEqual(raw[31] & 128, 0)
        self.assertEqual(raw[31] & 64, 64)
        self.assertEqual(keys.public_from_private(priv), pub)

    def test_preshared_key_length(self):
        self.assertEqual(len(base64.b64decode(keys.generate_preshared_key())), 32)


class TestValidation(unittest.TestCase):
    def test_good_config_has_no_problems(self):
        cfg = config_parser.parse_config(write_conf(GOOD_CONF))
        self.assertEqual(wg0.validate(cfg), [])

    def test_full_tunnel_requires_dns_before_connecting(self):
        conf = write_conf(
            "[Interface]\n"
            "PrivateKey = key\n"
            "Address = 10.0.0.2/32\n"
            "[Peer]\n"
            "PublicKey = peer\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "Endpoint = 192.0.2.1:51820\n"
        )
        cfg = config_parser.parse_config(conf)
        self.assertTrue(any("full-tunnel config has no DNS server" in p for p in wg0.validate(cfg)))
        with mock.patch("builtins.print"):
            self.assertEqual(wg0._cmd_up(conf, dry_run=True), 1)

    def test_full_tunnel_accepts_explicit_dns_and_dual_stack_routes(self):
        conf = write_conf(
            "[Interface]\n"
            "PrivateKey = key\n"
            "Address = 10.0.0.2/32\n"
            "DNS = 10.0.0.1\n"
            "[Peer]\n"
            "PublicKey = peer\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "Endpoint = 192.0.2.1:51820\n"
        )
        cfg = config_parser.parse_config(conf)
        self.assertFalse(any("full-tunnel config" in p for p in wg0.validate(cfg)))

    def test_refuses_ipv4_only_full_tunnel(self):
        conf = write_conf(
            "[Interface]\n"
            "PrivateKey = key\n"
            "Address = 10.0.0.2/32\n"
            "DNS = 10.0.0.1\n"
            "[Peer]\n"
            "PublicKey = peer\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 192.0.2.1:51820\n"
        )
        cfg = config_parser.parse_config(conf)
        self.assertTrue(any("no IPv6 default route" in p for p in wg0.validate(cfg)))
        with mock.patch.object(wg0, "TunnelManager") as manager, \
             redirect_stdout(io.StringIO()):
            self.assertEqual(wg0._cmd_up(conf, dry_run=True), 1)
        manager.assert_not_called()

    def test_refuses_dns_server_not_routed_through_tunnel(self):
        conf = write_conf(
            "[Interface]\n"
            "PrivateKey = key\n"
            "Address = 10.0.0.2/32\n"
            "DNS = 2001:4860:4860::8888\n"
            "[Peer]\n"
            "PublicKey = peer\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = 192.0.2.1:51820\n"
        )
        cfg = config_parser.parse_config(conf)
        self.assertTrue(any("DNS server" in p and "not routed" in p for p in wg0.validate(cfg)))
        with mock.patch("builtins.print"):
            self.assertEqual(wg0._cmd_up(conf, dry_run=True), 1)

    def test_rejects_non_ip_dns(self):
        cfg = config_parser.parse_config(
            write_conf("[Interface]\nPrivateKey = key\nDNS = dns.example\n")
        )
        self.assertTrue(any("DNS server is not a valid IP address" in p for p in wg0.validate(cfg)))

    def test_flags_missing_fields(self):
        cfg = config_parser.parse_config(write_conf("[Interface]\nAddress = 1.2.3.4/32\n"))
        problems = "\n".join(wg0.validate(cfg))
        self.assertIn("missing PrivateKey", problems)
        self.assertIn("no [Peer] sections", problems)


class TestTunnelManager(unittest.TestCase):
    def make_manager(self):
        return tm.TunnelManager(
            wireguard_exe=r"C:\Program Files\WireGuard\wireguard.exe",
            wg_exe=r"C:\Program Files\WireGuard\wg.exe",
        )

    def test_plan_connect_argv(self):
        conf = write_conf(GOOD_CONF)
        argv = self.make_manager().plan_connect(conf)
        self.assertEqual(argv[1], "/installtunnelservice")
        self.assertEqual(Path(argv[2]), conf.resolve())

    def test_plan_disconnect_argv(self):
        argv = self.make_manager().plan_disconnect("wg0")
        self.assertEqual(argv[1:], ["/uninstalltunnelservice", "wg0"])

    def test_connect_requires_admin(self):
        with mock.patch.object(tm, "is_admin", return_value=False):
            with self.assertRaises(tm.TunnelError):
                self.make_manager().connect(write_conf(GOOD_CONF))

    def test_connect_runs_plan_and_returns_stem(self):
        conf = write_conf(GOOD_CONF)
        mgr = self.make_manager()
        with mock.patch.object(tm, "is_admin", return_value=True), \
             mock.patch.object(tm, "_require_windows"), \
             mock.patch.object(tm.TunnelManager, "_run") as run:
            name = mgr.connect(conf)
        self.assertEqual(name, "wg0")
        run.assert_called_once()
        argv = run.call_args.args[0]
        self.assertEqual(argv[1:], ["/installtunnelservice", str(conf.resolve())])

    def test_connect_rejects_non_conf(self):
        mgr = self.make_manager()
        with mock.patch.object(tm, "is_admin", return_value=True), \
             mock.patch.object(tm, "_require_windows"):
            with self.assertRaises(tm.TunnelError):
                mgr.connect(write_conf(GOOD_CONF, name="wg0.txt"))

    def test_disconnect_missing_tunnel(self):
        mgr = self.make_manager()
        with mock.patch.object(tm, "is_admin", return_value=True), \
             mock.patch.object(tm, "_require_windows"), \
             mock.patch.object(tm, "_query_service_state", return_value=None):
            with self.assertRaises(tm.TunnelError):
                mgr.disconnect("wg0")
            # missing_ok should be silent
            mgr.disconnect("wg0", missing_ok=True)

    def test_disconnect_installed_runs_uninstall(self):
        mgr = self.make_manager()
        with mock.patch.object(tm, "is_admin", return_value=True), \
             mock.patch.object(tm, "_require_windows"), \
             mock.patch.object(tm, "_query_service_state", return_value=4), \
             mock.patch.object(tm.TunnelManager, "_run") as run:
            mgr.disconnect("wg0")
        argv = run.call_args.args[0]
        self.assertEqual(argv[1:], ["/uninstalltunnelservice", "wg0"])

    def test_status_maps_states(self):
        mgr = self.make_manager()
        with mock.patch.object(tm, "_query_service_state", return_value=None):
            st = mgr.status("wg0")
        self.assertFalse(st.installed)
        self.assertEqual(st.state, "not-installed")

        with mock.patch.object(tm, "_query_service_state", return_value=4):
            st = mgr.status("wg0")
        self.assertTrue(st.installed)
        self.assertTrue(st.running)
        self.assertEqual(st.state, "running")

        with mock.patch.object(tm, "_query_service_state", return_value=1):
            st = mgr.status("wg0")
        self.assertTrue(st.installed)
        self.assertFalse(st.running)
        self.assertEqual(st.state, "stopped")


if __name__ == "__main__":
    unittest.main(verbosity=2)
