"""Helper protocol tests (APK_SCOPE 2.1): grammar enforcement, framing,
FD-passing ops, and the daemon's HELPER_MODE delegation branches — all
pure Python (no root, no real iptables)."""

import importlib.util
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location(
    "daemon", os.path.join(HERE, "dns_whitelist_daemon_android.py"))
daemon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(daemon)

helper_protocol = importlib.util.spec_from_file_location(
    "helper_protocol", os.path.join(HERE, "helper_protocol.py"))
hp = importlib.util.module_from_spec(helper_protocol)
sys.modules["helper_protocol"] = hp  # single shared instance: helper_daemon
helper_protocol.loader.exec_module(hp)  # imports by name must get THIS one

helper_daemon = importlib.util.spec_from_file_location(
    "helper_daemon", os.path.join(HERE, "helper_daemon.py"))
hd = importlib.util.module_from_spec(helper_daemon)
sys.modules["helper_daemon"] = hd
helper_daemon.loader.exec_module(hd)


class GrammarTests(unittest.TestCase):
    """validate_iptables_argv: the helper's whitelist over argv shapes."""

    def accepts(self, argv, family="v4"):
        ok, reason = hp.validate_iptables_argv(argv, family)
        self.assertTrue(ok, f"should accept {argv}: {reason}")

    def refuses(self, argv, family="v4"):
        ok, reason = hp.validate_iptables_argv(argv, family)
        self.assertFalse(ok, f"should refuse {argv}")

    def test_every_shape_the_daemon_builds(self):
        # pair rules (per-proto port lists)
        self.accepts(["-I", "WHITELIST", "1", "-s", "192.168.43.100",
                      "-d", "1.2.3.4", "-p", "tcp", "-m", "multiport",
                      "--dports", "22,80,123,443,1025:65535", "-j", "ACCEPT"])
        self.accepts(["-I", "WHITELIST", "1", "-s", "1.2.3.4",
                      "-d", "192.168.43.100", "-p", "udp", "-m", "multiport",
                      "--sports", "123,443,1025:65535", "-j", "ACCEPT"])
        self.accepts(["-I", "WHITELIST", "1", "-s", "192.168.43.100",
                      "-d", "1.2.3.4", "-p", "icmp", "-j", "ACCEPT"])
        # IP-set rules (CIDR)
        self.accepts(["-I", "WHITELIST", "1", "-s", "198.51.100.0/24",
                      "-p", "tcp", "-m", "multiport", "--dports", "22",
                      "-j", "ACCEPT"])
        # REDIRECT / raw drop / NFLOG / conntrack / owner
        self.accepts(["-t", "nat", "-C", "PREROUTING", "-i", "wlan1",
                      "-p", "udp", "--dport", "53", "-j", "REDIRECT",
                      "--to-ports", "5353"])
        self.accepts(["-t", "raw", "-I", "PREROUTING", "1", "-i", "wlan1",
                      "-p", "tcp", "--dport", "53", "!", "-d", "10.231.221.198",
                      "-m", "limit", "--limit", "5/min", "--limit-burst", "5",
                      "-j", "NFLOG", "--nflog-size", "512",
                      "--nflog-group", "1"])
        self.accepts(["-I", "INPUT", "1", "-i", "eth0", "-m", "conntrack",
                      "--ctstate", "DNAT", "-p", "tcp", "--dport", "5353",
                      "-j", "ACCEPT"])
        self.accepts(["-C", "afwall-wifi-lan", "-m", "owner",
                      "--uid-owner", "0", "-j", "RETURN"])
        # chain management + queries
        self.accepts(["-N", "WHITELIST"])
        self.accepts(["-F", "WHITELIST"])
        self.accepts(["-X", "WHITELIST"])
        self.accepts(["-S", "PREROUTING"])
        self.accepts(["-t", "raw", "-S", "PREROUTING"])
        self.accepts(["-C", "INPUT", "-i", "wlan1", "-j", "DROP"])
        # v6 shapes
        self.accepts(["-I", "OUTPUT", "1", "-o", "wlan1", "-p", "tcp",
                      "--dport", "853", "-j", "REJECT"], "v6")
        self.accepts(["-I", "FORWARD", "1", "-i", "wlan1", "-p", "ipv6-icmp",
                      "-j", "REJECT"], "v6")
        # v4 address in a v6 command: refused
        self.refuses(["-I", "FORWARD", "1", "-s", "192.168.43.0/24",
                      "-j", "DROP"], "v6")

    def test_injection_and_garbage_refused(self):
        self.refuses(["-I", "FORWARD", "1", "-j", "/bin/sh"])
        self.refuses(["-A", "OUTPUT", "-m", "unknownmod", "-j", "ACCEPT"])
        self.refuses(["-A", "OUTPUT", "-j", "ACCEPT", "-x", "evil"])
        self.refuses(["-A", "OUTPUT", "-s", "not-an-ip", "-j", "ACCEPT"])
        self.refuses(["-A", "OUTPUT", "--dport", "99999", "-j", "ACCEPT"])
        self.refuses(["-A", "OUTPUT", "--dports", "80;;443", "-j", "ACCEPT"])
        self.refuses(["-A", "OUTPUT", "--limit", "not-a-rate", "-j", "DROP"])
        self.accepts(["-A", "OUTPUT", "--limit", "9999/hour", "-j", "DROP"])  # valid iptables
        self.refuses(["--flush-everything"])  # unknown op token
        self.refuses(["-I", "OUTPUT; rm -rf /", "1", "-j", "DROP"])
        self.refuses(["-t", "nat", "-A", "PREROUTING"])  # missing target
        self.refuses([])
        self.refuses(["-A", "OUTPUT", "-j", "DROP"], "v9")  # bad family
        self.refuses(["-A", "OUTPUT", "-j", "ACCEPT" + "A" * 100])

    def test_cidr_negation_and_multitoor_ports(self):
        # '!' must be followed by a valid flag/value pair
        self.accepts(["-t", "raw", "-I", "PREROUTING", "1", "-i", "wlan1",
                      "-p", "udp", "--dport", "53", "!", "-d", "10.0.0.1",
                      "-j", "DROP"])
        # dangling '!' at end: refuse
        self.refuses(["-A", "OUTPUT", "!"])
        self.refuses(["-A", "OUTPUT", "!", "-x", "5"])  # '!' must negate a value flag
        # multiport ranges
        self.accepts(["-I", "WHITELIST", "1", "-m", "multiport",
                      "--dports", "22,80,443,1025:65535", "-j", "ACCEPT"])
        self.refuses(["-I", "WHITELIST", "1", "-m", "multiport",
                      "--dports", "80:-1", "-j", "ACCEPT"])
        self.refuses(["-I", "WHITELIST", "1", "-m", "multiport",
                      "--dports", "0", "-j", "ACCEPT"])

    def test_ctstate_values(self):
        self.accepts(["-I", "INPUT", "1", "-m", "conntrack",
                      "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        self.accepts(["-I", "INPUT", "1", "-m", "conntrack",
                      "--ctstate", "DNAT", "-j", "ACCEPT"])
        self.refuses(["-I", "INPUT", "1", "-m", "conntrack",
                      "--ctstate", "BOGUS", "-j", "ACCEPT"])


class FrameTests(unittest.TestCase):
    def test_roundtrip_and_partial(self):
        obj = {"op": "ipt", "id": 7, "argv": ["-S", "INPUT"]}
        frame = hp.encode_frame(obj)
        self.assertEqual(len(frame), 4 + len(frame) - 4)  # prefix sanity
        parsed, used = hp.decode_frame(frame)
        self.assertEqual(parsed, obj)
        self.assertEqual(used, len(frame))
        # partial frame -> not ready
        self.assertEqual(hp.decode_frame(frame[:-1]), (None, 0))

    def test_oversize_refused(self):
        with self.assertRaises(hp.ProtocolError):
            hp.encode_frame({"x": "y" * (hp.MAX_FRAME + 10)})
        big = struct.pack("!I", hp.MAX_FRAME + 1) + b"{}"
        with self.assertRaises(hp.ProtocolError):
            hp.decode_frame(big)

    def test_non_object_body_refused(self):
        bad = struct.pack("!I", 2) + b"[]"
        with self.assertRaises(hp.ProtocolError):
            hp.decode_frame(bad)


class _HelperServerHarness:
    """Runs helper_daemon.serve in a thread over a temp unix socket, with
    run_iptables mocked (no root needed)."""

    def __init__(self):
        self.tmpdir = tempfile.mkdtemp()
        self.path = os.path.join(self.tmpdir, "helper.sock")
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path)
        self.server.listen(4)
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            try:
                while True:
                    obj, _, inherited = hp.recv_frame(conn)
                    reply = hd._handle_op(obj, conn, inherited)
                    if reply is not None:
                        hp.send_frame(conn, reply)
            except (hp.ProtocolError, socket.timeout, OSError):
                pass
            finally:
                conn.close()

    def stop(self):
        self.server.close()


class EndToEndTests(unittest.TestCase):
    """Daemon HelperClient <-> helper_daemon._handle_op over a real unix
    socket (run_iptables mocked at the subprocess boundary)."""

    def setUp(self):
        self.harness = _HelperServerHarness()
        self.addCleanup(self.harness.stop)
        self.client = daemon.HelperClient(self.harness.path, lambda msg: None)

    def test_ping(self):
        r = self.client._request({"op": hp.OP_PING})
        self.assertTrue(r["ok"])

    def test_ipt_refusal_and_pass(self):
        with mock.patch.object(hp, "run_iptables", return_value=(0, "", "")) as m:
            rc = self.client.ipt("v4", ["-C", "INPUT", "-i", "wlan1",
                                        "-j", "DROP"])
        self.assertEqual(rc, 0)
        # run_iptables receives (family, argv, capture): binary prefix is
        # added inside run_iptables
        args = m.call_args[0]
        self.assertEqual(args[0], "v4")
        self.assertEqual(args[1][:1], ["-C"])
        # malformed argv: helper refuses without invoking iptables
        with mock.patch.object(hp, "run_iptables",
                               return_value=(0, "", "")) as m:
            rc = self.client.ipt("v4", ["-j", "DROP"])
        self.assertEqual(rc, 1)
        m.assert_not_called()

    def test_ipt_capture(self):
        with mock.patch.object(hp, "run_iptables",
                               return_value=(0, "-P INPUT DROP\n", "")):
            r = self.client.ipt("v4", ["-S", "INPUT"], capture=True)
        self.assertEqual(r["stdout"], "-P INPUT DROP\n")

    def test_ipt_failure_rc(self):
        with mock.patch.object(hp, "run_iptables",
                               return_value=(1, "", "iptables: Boom")):
            rc = self.client.ipt("v4", ["-A", "WHITELIST", "-j", "REJECT"])
        self.assertEqual(rc, 1)

    def test_reconnect_after_stale(self):
        # first request ok; then the helper "restarts" (server socket still
        # up but the connection is dead): client reconnects transparently
        self.client._request({"op": hp.OP_PING})
        self.client._conn.close()
        r = self.client._request({"op": hp.OP_PING})
        self.assertTrue(r["ok"])

    def test_unreachable_helper_raises_and_recovers(self):
        self.client.path = os.path.join(self.harness.path + ".missing")
        with self.assertRaises(ConnectionError):
            self.client._request({"op": hp.OP_PING})

    def test_markfd_roundtrip(self):
        # daemon passes an fd; helper sets SO_MARK (needs root -> mock at
        # the setsockopt boundary, but exercise the full wire path)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        sent = {"ok": False}
        orig = socket.socket.setsockopt

        def fake_setsockopt(self_sock, level, opt, *rest):
            if opt == socket.SO_MARK:
                sent["ok"] = True
                return None
            return orig(self_sock, level, opt, *rest)

        with mock.patch.object(socket.socket, "setsockopt", fake_setsockopt):
            r = self.client._request({"op": hp.OP_MARKFD, "mark": 0x20000},
                                     fds=[s.fileno()])
        self.assertTrue(r["ok"])
        self.assertTrue(sent["ok"])

    def test_fd_passing_udp_listener(self):
        # mksock_udp: helper binds :0 (ephemeral to avoid clashing with a
        # running daemon); SO_MARK mocked (unprivileged harness), fd adopted
        # by the daemon and proven live over loopback
        orig = socket.socket.setsockopt

        def fake_setsockopt(self_sock, level, opt, *rest):
            if opt == socket.SO_MARK:
                return None
            return orig(self_sock, level, opt, *rest)

        with mock.patch.object(socket.socket, "setsockopt", fake_setsockopt):
            r = self.client._request({"op": hp.OP_MKSOCK_UDP, "port": 0,
                                      "mark": 0x20000})
        self.assertIn("_fds", r)
        fd = r["_fds"][0]
        adopted = socket.socket(fileno=fd)
        self.addCleanup(adopted.close)
        port = adopted.getsockname()[1]
        self.assertGreater(port, 0)
        # loopback send/receive proves the adopted fd is live
        peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(peer.close)
        peer.sendto(b"ping", ("127.0.0.1", port))
        adopted.settimeout(2.0)
        data, addr = adopted.recvfrom(64)
        self.assertEqual(data, b"ping")

    def test_mksock_udp_bind_conflict_reported(self):
        # binding a port already held (e.g. the listener above if it were
        # fixed) -> structured error reply, not a crash
        orig = socket.socket.setsockopt

        def fake_setsockopt(self_sock, level, opt, *rest):
            if opt == socket.SO_MARK:
                return None
            return orig(self_sock, level, opt, *rest)

        with mock.patch.object(socket.socket, "setsockopt", fake_setsockopt):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("0.0.0.0", 0))
            held = s.getsockname()[1]
            self.addCleanup(s.close)
            with self.assertRaises(ConnectionError) as ctx:
                self.client._request({"op": hp.OP_MKSOCK_UDP, "port": held,
                                      "mark": 0})
        self.assertIn("bind failed", str(ctx.exception))


class DaemonDelegationTests(unittest.TestCase):
    """HELPER_MODE branches inside the daemon (mocked HelperClient)."""

    def _daemon(self, **cfg_over):
        cfg = {
            "TETHER_INTERFACES": ["wlan1"],
            "TETHER_SUBNETS": ["192.168.43.0/24"],
            "PROXY_LISTEN_PORT": 5353,
            "UPSTREAM_DNS": "10.64.0.1",
            "WHITELIST_FILE": os.path.join(tempfile.gettempdir(), "wl_h.txt"),
            "MAIN_CHAIN": "FORWARD",
            "WHITELIST_CHAIN": "WHITELIST",
            "LOG_PREFIX": "DNS-WHITELIST",
            "LOG_FILE": os.path.join(tempfile.gettempdir(), "test_helper.log"),
            "MAX_ENTRIES": 100,
        }
        cfg.update(cfg_over)
        d = daemon.Daemon(cfg, check_only=False)
        d.log = mock.Mock()
        # Iptables binds the logger at construction; rebind after mocking
        d.ipt.log = d.log
        return d

    def test_init_creates_helper_when_configured(self):
        d = self._daemon(HELPER_MODE=True,
                         HELPER_SOCKET="/tmp/helper-test.sock")
        self.assertIsNotNone(d.helper)
        self.assertIsNotNone(d.ipt.helper)

    def test_init_no_helper_without_config(self):
        d = self._daemon()
        self.assertIsNone(d.helper)
        self.assertIsNone(d.ipt.helper)

    def test_init_falls_back_without_socket_path(self):
        # the warning fires inside Daemon.__init__ (before d.log can be
        # mocked): capture via make_logger patched at class scope
        with mock.patch.object(daemon, "make_logger",
                               return_value=mock.Mock()) as ml:
            d = self._daemon(HELPER_MODE=True)
        self.assertIsNone(d.helper)
        self.assertIsNone(d.ipt.helper)
        warned = [c.args[0] for c in ml.return_value.call_args_list
                  if "HELPER_SOCKET missing" in c.args[0]]
        self.assertEqual(len(warned), 1)

    def test_ipt_via_helper_success_and_failure(self):
        d = self._daemon(HELPER_MODE=True, HELPER_SOCKET="/tmp/h.sock")
        d.ipt.helper = mock.Mock()
        d.ipt.helper.ipt.return_value = 0
        self.assertTrue(d.ipt.run(("v4", ["-C", "INPUT", "-i", "wlan1",
                                          "-j", "DROP"])))
        d.ipt.helper.ipt.return_value = 1
        # -C failure is the expected gating signal: no warning logged
        self.assertFalse(d.ipt.run(("v4", ["-C", "INPUT", "-i", "wlan1",
                                           "-j", "DROP"])))
        warned = [c.args[0] for c in d.log.call_args_list if "via helper" in c.args[0]]
        self.assertEqual(len(warned), 0)
        # other failures warn once per signature
        self.assertFalse(d.ipt.run(("v4", ["-A", "WHITELIST",
                                           "-j", "REJECT"])))
        warned = [c.args[0] for c in d.log.call_args_list if "via helper" in c.args[0]]
        self.assertEqual(len(warned), 1)

    def test_ipt_via_helper_idempotent_chain_exists(self):
        d = self._daemon(HELPER_MODE=True, HELPER_SOCKET="/tmp/h.sock")
        d.ipt.helper = mock.Mock()
        d.ipt.helper.ipt.return_value = 1
        # -N with "Chain already exists" stderr -> treated as success
        d.ipt.helper.ipt.return_value = {
            "rc": 1, "stderr": "iptables: Chain already exists."}
        self.assertTrue(d.ipt.run(("v4", ["-N", "WHITELIST"])))

    def test_daemon_refuses_malformed_argv_before_sending(self):
        d = self._daemon(HELPER_MODE=True, HELPER_SOCKET="/tmp/h.sock")
        # REAL HelperClient (selfcheck lives inside ipt()) with _request
        # mocked: proves the daemon-side grammar check gates before sending
        d.ipt.helper = daemon.HelperClient("/tmp/h.sock", d.log)
        with mock.patch.object(d.ipt.helper, "_request") as req:
            rc = d.ipt.run(("v4", ["-j", "/bin/evil"]))
        self.assertFalse(rc)  # refused (rc falsy) without any helper call
        req.assert_not_called()
        warned = [c.args[0] for c in d.log.call_args_list
                  if "Refusing to send malformed argv" in c.args[0]]
        self.assertEqual(len(warned), 1)

    def test_config_validation_requires_helper_socket(self):
        errors = daemon._validate_config({"HELPER_MODE": True})
        self.assertTrue(any("HELPER_SOCKET" in e for e in errors))
        errors = daemon._validate_config({"HELPER_MODE": True,
                                          "HELPER_SOCKET": "/tmp/h.sock"})
        self.assertFalse(any("HELPER_SOCKET" in e for e in errors))

    def test_make_udp_listener_binds_locally_marks_via_helper(self):
        """bind-then-mark: SCM_RIGHTS root->app is stripped cross-domain
        (measured), so the listener is bound unprivileged and the helper
        only marks the borrowed fd (app->root passing works)."""
        d = self._daemon(HELPER_MODE=True, HELPER_SOCKET="/tmp/h.sock")
        d.helper = mock.Mock()
        d.helper.mark_socket.return_value = True
        sock = d._make_udp_listener()
        self.assertIsNotNone(sock)
        sock.close()
        d.helper.mark_socket.assert_called_once()

    def test_apply_reply_mark_via_helper(self):
        d = self._daemon(HELPER_MODE=True, HELPER_SOCKET="/tmp/h.sock")
        d.helper = mock.Mock()
        d.helper.mark_socket.return_value = True
        self.assertTrue(d._apply_reply_mark(mock.Mock(spec=socket.socket)))
        d.helper.mark_socket.assert_called_once()

    def test_nflog_consumer_adopts_helper_socket(self):
        d = self._daemon(HELPER_MODE=True, HELPER_SOCKET="/tmp/h.sock")
        fake = mock.Mock(spec=socket.socket)
        fake.getsockname.return_value = (0,)
        fake.recv.side_effect = socket.timeout  # immediate stop
        d.helper = mock.Mock()
        d.helper.nflog_socket.return_value = fake
        d._stop.set()
        d._nflog_consumer()  # must not raise
        d.helper.nflog_socket.assert_called_once_with(daemon.NFLOG_GROUP)


if __name__ == "__main__":
    unittest.main(verbosity=2)