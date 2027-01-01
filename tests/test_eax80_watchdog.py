import argparse
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import eax80_watchdog as wd


# Verified 176-byte (0xB0) Blowfish ECB mode-2 payload for
# mac="AA:BB:CC:DD:EE:FF", user="testuser", password="test-password-123".
_KAT_HEX = (
    "ed44f143dea8a9a8a1130df9db902dd2ba646caaf0c3a190c176719355645daf"
    "5b68ff99f9150f1754994567c8824f20f9b4559e72bf5bae71dd26cfd96d8c2f"
    "2fdfb34c80e48edf54994567c8824f2054994567c8824f2054994567c8824f20"
    "54994567c8824f2054994567c8824f2054994567c8824f2054994567c8824f20"
    "54994567c8824f2054994567c8824f2054994567c8824f2054994567c8824f20"
    "54994567c8824f2054994567c8824f20"
)


class _FakeTelnet:
    def __init__(self, responses: list[str], *, fail_login: str | None = None):
        self._responses = list(responses)
        self._fail_login = fail_login
        self.commands: list[str] = []
        self.logged_in: tuple[str, str] | None = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def login(self, user: str, password: str) -> None:
        self.logged_in = (user, password)
        if self._fail_login:
            raise wd.WatchdogError(self._fail_login)

    def run(self, command: str, wait: float = 4.0) -> str:
        self.commands.append(command)
        return self._responses.pop(0) if self._responses else ""


def _base_config(**overrides) -> wd.WatchdogConfig:
    defaults = dict(
        host="192.168.1.250",
        mac="AA:BB:CC:DD:EE:FF",
        user="admin",
        password="test-password-123",
    )
    defaults.update(overrides)
    return wd.WatchdogConfig(**defaults)


class ConfigTests(unittest.TestCase):
    def test_normalize_mac_formats(self):
        self.assertEqual(wd.normalize_mac("aa:bb:cc:dd:ee:ff"), "AABBCCDDEEFF")
        self.assertEqual(wd.normalize_mac("aa-bb-cc-dd-ee-ff"), "AABBCCDDEEFF")
        self.assertEqual(wd.normalize_mac("AABBCCDDEEFF"), "AABBCCDDEEFF")
        with self.assertRaises(ValueError):
            wd.normalize_mac("not-a-mac")

    def test_config_defaults_and_ticks(self):
        cfg = _base_config()
        self.assertEqual(cfg.mac, "AABBCCDDEEFF")
        self.assertEqual(cfg.target, "auto")
        self.assertEqual(cfg.iface, "eth6")
        self.assertEqual(cfg.bounce_ticks, 3)
        self.assertEqual(cfg.reboot_ticks, 15)
        self.assertEqual(cfg.config_tag, "v1 target=auto iface=eth6 bounce=3 reboot=15")

    def test_config_validation_errors(self):
        with self.assertRaises(ValueError):
            _base_config(host="")
        with self.assertRaises(ValueError):
            _base_config(password="")
        with self.assertRaises(ValueError):
            _base_config(password="line1\nline2")
        with self.assertRaises(ValueError):
            _base_config(user="admin\r")
        with self.assertRaises(ValueError):
            _base_config(user="é" * 9)  # 18 UTF-8 bytes > 16
        with self.assertRaises(ValueError):
            _base_config(target="not-an-ip")
        with self.assertRaises(ValueError):
            _base_config(target="999.999.999.999")
        with self.assertRaises(ValueError):
            _base_config(iface="-eth6")
        with self.assertRaises(ValueError):
            _base_config(iface="eth6; rm -rf /")
        with self.assertRaises(ValueError):
            _base_config(bounce_seconds=30)
        with self.assertRaises(ValueError):
            _base_config(bounce_seconds=180, reboot_seconds=180)

    def test_secret_file_preserves_hash_prefixed_password(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "pw"
            p.write_text("#secret-pw!\n", encoding="utf-8")
            self.assertEqual(wd._read_secret_file(str(p), "Password"), "#secret-pw!")

    def test_interactive_getpass_prompt_and_noninteractive_error(self):
        args = argparse.Namespace(
            host="192.168.1.250",
            mac="AA:BB:CC:DD:EE:FF",
            user="admin",
            password_file="",
            target="auto",
            iface="eth6",
            bounce_after=180,
            reboot_after=900,
            ntfy_url="",
            ntfy_url_file="",
        )
        with mock.patch.dict("os.environ", {}, clear=True):
            with mock.patch.object(wd.sys.stdin, "isatty", return_value=True), mock.patch.object(
                wd.getpass, "getpass", return_value="prompted-pw"
            ):
                cfg = wd._build_config(args)
                self.assertEqual(cfg.password, "prompted-pw")

            with mock.patch.object(wd.sys.stdin, "isatty", return_value=False):
                with self.assertRaisesRegex(ValueError, "non-interactive"):
                    wd._build_config(args)


class MagicPacketTests(unittest.TestCase):
    def test_schneier_pi_table_anchors(self):
        self.assertEqual(wd._PI_P_ARRAY[0], 0x243F6A88)
        self.assertEqual(wd._PI_P_ARRAY[-1], 0x8979FB1B)
        self.assertEqual(wd._PI_S_BOXES[0][0], 0xD1310BA6)
        self.assertEqual(wd._PI_S_BOXES[3][-1], 0x3AC372E6)

    def test_machin_blowfish_matches_known_answer_vector(self):
        pkt = wd.build_magic_packet("AA:BB:CC:DD:EE:FF", "testuser", "test-password-123")
        self.assertEqual(len(pkt), 0xB0)
        self.assertEqual(pkt.hex(), _KAT_HEX)
        self.assertEqual(pkt, wd.build_magic_packet("aabbccddeeff", "testuser", "test-password-123"))

    def test_utf8_byte_bounds(self):
        with self.assertRaises(ValueError):
            wd.build_magic_packet("AA:BB:CC:DD:EE:FF", "é" * 9, "pw")
        with self.assertRaises(ValueError):
            wd.build_magic_packet("AA:BB:CC:DD:EE:FF", "admin", "é" * 33)


class RenderScriptTests(unittest.TestCase):
    def test_renders_standalone_template_cleanly(self):
        cfg = _base_config(target="192.168.1.1", iface="eth5", bounce_seconds=120, reboot_seconds=600)
        script = wd.render_watchdog_script(cfg)
        self.assertTrue(script.startswith("#!/bin/sh\n"))
        self.assertIn(f"# WATCHDOG_CONFIG: {cfg.config_tag}", script)
        self.assertIn('CONFIG_TARGET="192.168.1.1"', script)
        self.assertIn('IFACE="eth5"', script)
        self.assertIn("BOUNCE_TICKS=2", script)
        self.assertIn("REBOOT_TICKS=10", script)
        self.assertIn('if [ "$FAIL_COUNT" -ge "$BOUNCE_TICKS" ]', script)
        self.assertIn('$2!="0.0.0.0" && $2!~/^127\\./ && $4~/G/', script)
        self.assertIn('PERSIST_EVENTS="/data/eax80-monitor.events"', script)
        self.assertIn("grep -q '^key_mgmt=SAE'", script)
        self.assertIn("set dot11RSNAConfigPMKLifetime 31536000", script)
        for leftover in ("__CONFIG_TAG__", "__TARGET__", "__IFACE__", "__BOUNCE_TICKS__", "__REBOOT_TICKS__"):
            self.assertNotIn(leftover, script)


class TelnetClientTests(unittest.TestCase):
    def test_split_iac_invalid_utf8_slicing_and_pty_echo(self):
        client_sock, server_sock = socket.socketpair()
        server_received = bytearray()

        def fake_utelnetd():
            try:
                # Split IAC DO ECHO across chunks + 2-byte IAC NOP + invalid UTF-8 byte 0x80
                server_sock.sendall(bytes((255,)))
                server_sock.sendall(bytes((253, 1, 255, 241, 0x80)) + b"EAX80 login: ")
                data = server_sock.recv(1024)
                server_received.extend(data)
                server_sock.sendall(b"Password: ")
                server_received.extend(server_sock.recv(1024))
                server_sock.sendall(b"\r\n# ")

                # Command 1: invalid UTF-8 byte before token + command 2 output pipelined right after
                buf = b""
                while b"DONE_1" not in buf:
                    buf += server_sock.recv(1024)
                server_sock.sendall(b'cmd1\r\necho __WD_"DONE_1"__\r\n')
                server_sock.sendall(b"\x80FIRST_OK\r\n__WD_DONE_1__\r\n# ")

                buf = b""
                while b"DONE_2" not in buf:
                    buf += server_sock.recv(1024)
                server_sock.sendall(b'cmd2\r\necho __WD_"DONE_2"__\r\nSECOND_OK\r\n__WD_DONE_2__\r\n# ')
                try:
                    server_sock.settimeout(0.5)
                    server_sock.recv(1024)
                except OSError:
                    pass
            finally:
                server_sock.close()

        t = threading.Thread(target=fake_utelnetd, daemon=True)
        t.start()
        try:
            with wd._TelnetClient("127.0.0.1", sock=client_sock) as client:
                client.login("admin", "secret")
                out1 = client.run("cmd1")
                out2 = client.run("cmd2")
            self.assertIn("FIRST_OK", out1)
            self.assertNotIn("SECOND_OK", out1)
            self.assertIn("SECOND_OK", out2)
        finally:
            t.join(timeout=2.0)

        self.assertIn(bytes((255, 252, 1)), server_received)

    def test_eof_raises_watchdog_error(self):
        client_sock, server_sock = socket.socketpair()
        server_sock.close()
        with wd._TelnetClient("127.0.0.1", sock=client_sock) as client:
            with self.assertRaisesRegex(wd.WatchdogError, "closed unexpectedly"):
                client.login("admin", "secret")


class EnsureWatchdogTests(unittest.TestCase):
    def test_already_running_ok_skips_log_scrape_without_ntfy(self):
        cfg = _base_config()
        fake = _FakeTelnet([f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nPID=4321\nUPTIME=86400\n"])
        with mock.patch.object(wd, "_tcp_probe", return_value="open"), mock.patch.object(
            wd, "_TelnetClient", return_value=fake
        ):
            msg = wd.ensure_watchdog(cfg, state={})
        self.assertEqual(msg, "ok (pid=4321)")
        self.assertEqual(len(fake.commands), 1)

    @mock.patch.object(wd.time, "sleep", return_value=None)
    def test_telnet_closed_enables_and_deploys_atomically(self, _sleep):
        cfg = _base_config()
        fake = _FakeTelnet([
            "HEADER=\nUPTIME=120\n",
            "",  # atomic write .tmp + mv
            "",  # kill old
            "",  # start
            f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nPID=9001\nUPTIME=121\n",
        ])
        with mock.patch.object(wd, "_tcp_probe", side_effect=["refused", "open"]), mock.patch.object(
            wd, "_send_magic_packet", return_value=True
        ) as magic_mock, mock.patch.object(wd, "_TelnetClient", return_value=fake):
            msg = wd.ensure_watchdog(cfg, state={})
        magic_mock.assert_called_once()
        self.assertEqual(msg, "telnet enabled; deployed (pid=9001)")
        self.assertTrue(any(f"{wd.SCRIPT_PATH}.tmp" in c and "mv -f" in c for c in fake.commands))

    def test_stop_monitor_returns_stopped_without_restarting(self):
        cfg = _base_config()
        fake = _FakeTelnet([f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nUPTIME=5000\nSTOPPED=1\n"])
        with mock.patch.object(wd, "_tcp_probe", return_value="open"), mock.patch.object(
            wd, "_TelnetClient", return_value=fake
        ):
            msg = wd.ensure_watchdog(cfg, state={})
        self.assertIn("stopped (STOP_MONITOR present)", msg)
        self.assertEqual(len(fake.commands), 1)

    @mock.patch.object(wd.time, "sleep", return_value=None)
    def test_failed_restart_preserves_last_uptime_s(self, _sleep):
        cfg = _base_config()
        state = {"last_uptime_s": 10000}
        fake = _FakeTelnet([
            f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nUPTIME=120\n",
            "",
            f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nUPTIME=121\n",  # no PID -> fail
        ])
        with mock.patch.object(wd, "_tcp_probe", return_value="open"), mock.patch.object(
            wd, "_TelnetClient", return_value=fake
        ):
            with self.assertRaisesRegex(wd.WatchdogError, "did not stay running"):
                wd.ensure_watchdog(cfg, state=state)
        self.assertEqual(state["last_uptime_s"], 10000)

    def test_ntfy_seed_filter_and_dedup(self):
        cfg = _base_config(ntfy_url="https://ntfy.sh/test-topic")
        state: dict = {}
        sent: list[tuple] = []

        def fake_ntfy(url, title, message, priority=3, tags=None):
            sent.append((url, title, message, priority))
            return True

        with mock.patch.object(wd, "_tcp_probe", return_value="open"), mock.patch.object(
            wd, "send_ntfy", side_effect=fake_ntfy
        ):
            # Run 1: empty log seeds cursor
            fake1 = _FakeTelnet([f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nPID=100\nUPTIME=500\n", ""])
            with mock.patch.object(wd, "_TelnetClient", return_value=fake1):
                wd.ensure_watchdog(cfg, state=state)
            self.assertEqual(sent, [])

            # Run 2: bounced=0 ignored, ACTION_WIFI_BOUNCE sent
            log2 = (
                "2026-01-01T10:00:00Z RECOVERED after=2ticks bounced=0 up=600s\n"
                "2026-01-01T11:00:00Z ACTION_WIFI_BOUNCE eth6 after=6ticks up=4200s\n"
            )
            fake2 = _FakeTelnet([f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nPID=100\nUPTIME=4210\n", log2])
            with mock.patch.object(wd, "_TelnetClient", return_value=fake2):
                msg2 = wd.ensure_watchdog(cfg, state=state)
            self.assertIn("notified=1", msg2)
            self.assertEqual(len(sent), 1)

            # Run 3: duplicate not re-sent
            fake3 = _FakeTelnet([f"HEADER=# WATCHDOG_CONFIG: {cfg.config_tag}\nPID=100\nUPTIME=4500\n", log2])
            with mock.patch.object(wd, "_TelnetClient", return_value=fake3):
                wd.ensure_watchdog(cfg, state=state)
            self.assertEqual(len(sent), 1)


class WatchLoopTests(unittest.TestCase):
    def test_tcp23_exact_reboot_detection_and_bounce_skip_without_ntfy(self):
        cfg = _base_config()
        # Tick 1: HTTP timeout (down)
        # Tick 2: HTTP open -> recovery -> TCP/23 open (bounce, no ntfy => skip ensure!)
        # Tick 3: HTTP timeout (down)
        # Tick 4: HTTP open -> recovery -> TCP/23 refused (reboot => call ensure!)
        probes = iter(["timeout", "open", "open", "timeout", "open", "refused"])
        with mock.patch.object(wd.time, "sleep", return_value=None), mock.patch.object(
            wd, "_tcp_probe", side_effect=lambda *_: next(probes)
        ), mock.patch.object(wd, "ensure_watchdog", return_value="ok (pid=1)") as ensure_mock:
            wd.watch_loop(cfg, state={}, max_iterations=4)
        # Called on startup + tick 4 reboot only (skipped tick 2 non-reboot recovery)
        self.assertEqual(ensure_mock.call_count, 2)

    def test_periodic_tcp23_catches_fast_reboot_between_http_polls(self):
        cfg = _base_config()
        # TELNET_CHECK_EVERY healthy HTTP ticks; on last tick, periodic TCP/23 check returns "refused"
        probes = iter(["open"] * wd.TELNET_CHECK_EVERY + ["refused"])
        with mock.patch.object(wd.time, "sleep", return_value=None), mock.patch.object(
            wd, "_tcp_probe", side_effect=lambda *_: next(probes)
        ), mock.patch.object(wd, "ensure_watchdog", return_value="ok (pid=1)") as ensure_mock:
            wd.watch_loop(cfg, state={}, max_iterations=wd.TELNET_CHECK_EVERY)
        self.assertEqual(ensure_mock.call_count, 2)

    def test_login_timeout_does_not_trigger_one_hour_backoff(self):
        cfg = _base_config()
        state: dict = {}
        fake = _FakeTelnet([], fail_login="EAX80 telnet login timed out")
        with mock.patch.object(wd, "_tcp_probe", return_value="open"), mock.patch.object(
            wd, "_TelnetClient", return_value=fake
        ):
            with self.assertRaisesRegex(wd.WatchdogError, "timed out"):
                wd.ensure_watchdog(cfg, state=state)
        self.assertNotIn("retry_at", state)

    def test_respects_login_backoff_without_retry_spam(self):
        cfg = _base_config()
        state: dict = {}

        def fail_refused(_cfg, st):
            st["retry_at"] = 999999999.0
            raise wd.WatchdogError("EAX80 telnet credentials refused")

        with mock.patch.object(wd.time, "sleep", return_value=None), mock.patch.object(
            wd.time, "monotonic", return_value=100.0
        ), mock.patch.object(wd, "_tcp_probe", return_value="open"), mock.patch.object(
            wd, "ensure_watchdog", side_effect=fail_refused
        ) as ensure_mock:
            wd.watch_loop(cfg, state=state, max_iterations=5)
        # Startup failed and set retry_at; ticks 1..5 did not spam retries
        self.assertEqual(ensure_mock.call_count, 1)


if __name__ == "__main__":
    unittest.main()
