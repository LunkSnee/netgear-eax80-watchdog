#!/usr/bin/env python3
"""Standalone backhaul watchdog manager for NETGEAR Nighthawk EAX80 extenders.

Works around the stock V1.0.1.70_1.0.2 firmware 5 GHz uplink deadlock
(`wl1: scan request blocked for association in progress`, BCME -16) by deploying
and maintaining `eax80-monitor.sh` on the extender over Netgear's LAN telnet
interface.

Standard library only (Python 3.11+).
"""

import argparse
import base64
from dataclasses import dataclass
import getpass
import hashlib
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TELNET_PORT = 23
HTTP_PORT = 80
TELNET_TIMEOUT = 8.0
LOGIN_BACKOFF_SECONDS = 3600
CHECK_INTERVAL_SECONDS = 60
WATCH_INTERVAL_SECONDS = 120
TELNET_CHECK_EVERY = 30  # every 30 * 120s = 60 min in --watch mode
SCRIPT_PATH = "/data/eax80-monitor.sh"
SCRIPT_TEMPLATE = Path(__file__).with_name("eax80-monitor.sh")
SCRIPT_VERSION = "v1"
USB_MNT = "/var/tmp/mnt/usb0/part1"
USB_LOG_PATH = f"{USB_MNT}/eax80-monitor/monitor.log"
TMP_LOG_PATH = "/tmp/eax80-monitor.log"
PERSIST_EVENTS_PATH = "/data/eax80-monitor.events"
STOP_FILE_PATH = f"{USB_MNT}/STOP_MONITOR"

# RFC 854 Telnet command bytes used to refuse all option negotiations.
_IAC, _DONT, _DO, _WONT, _WILL, _SB, _SE = 255, 254, 253, 252, 251, 250, 240

_U4_BE = struct.Struct(">I")
_U4_2_LE = struct.Struct("<2I")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{12}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,15}$")
_EVENT_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+(ACTION_WIFI_BOUNCE|ACTION_REBOOT|RECOVERED)\b(.*)$"
)


class WatchdogError(RuntimeError):
    """Raised when ensuring the EAX80 watchdog fails."""


@dataclass(frozen=True)
class WatchdogConfig:
    host: str
    mac: str
    user: str = "admin"
    password: str = ""
    target: str = "auto"
    iface: str = "eth6"
    bounce_seconds: int = 180
    reboot_seconds: int = 900
    ntfy_url: str | None = None

    def __post_init__(self):
        object.__setattr__(self, "mac", normalize_mac(self.mac))
        if not self.host:
            raise ValueError("EAX80 host is required (--host or EAX80_HOST)")
        if not self.user or len(self.user.encode("utf-8")) > 16 or "\r" in self.user or "\n" in self.user:
            raise ValueError("EAX80 user must be 1-16 UTF-8 bytes without newlines")
        if not self.password or "\r" in self.password or "\n" in self.password:
            raise ValueError("EAX80 password is required and must not contain newlines")
        if len(self.password.encode("utf-8")) > 64:
            raise ValueError("EAX80 password exceeds 64 UTF-8 bytes")
        if self.target != "auto":
            try:
                ipaddress.IPv4Address(self.target)
            except ValueError:
                raise ValueError("Ping target must be 'auto' or a valid IPv4 address") from None
        if not _IFACE_RE.fullmatch(self.iface):
            raise ValueError("Invalid uplink interface name")
        if self.bounce_seconds < CHECK_INTERVAL_SECONDS:
            raise ValueError(f"bounce_seconds must be >= {CHECK_INTERVAL_SECONDS}")
        if self.reboot_seconds <= self.bounce_seconds:
            raise ValueError("reboot_seconds must be > bounce_seconds")

    @property
    def bounce_ticks(self) -> int:
        return max(1, (self.bounce_seconds + CHECK_INTERVAL_SECONDS - 1) // CHECK_INTERVAL_SECONDS)

    @property
    def reboot_ticks(self) -> int:
        return max(
            self.bounce_ticks + 1,
            (self.reboot_seconds + CHECK_INTERVAL_SECONDS - 1) // CHECK_INTERVAL_SECONDS,
        )

    @property
    def config_tag(self) -> str:
        return (
            f"{SCRIPT_VERSION} target={self.target} iface={self.iface} "
            f"bounce={self.bounce_ticks} reboot={self.reboot_ticks}"
        )


def normalize_mac(mac: str) -> str:
    cleaned = mac.strip().replace(":", "").replace("-", "").upper()
    if not _MAC_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    return cleaned


def _blowfish_pi_tables() -> tuple[tuple[int, ...], tuple[tuple[int, ...], ...]]:
    """Generate the standard Blowfish P-array (18) and S-boxes (4x256) from hex digits of pi - 3.

    Computing the fractional hex digits of pi via Machin's formula keeps this file free of a
    4 KB literal hex table while remaining provably standard (nothing-up-my-sleeve) constants.
    """
    n_words = 18 + 4 * 256
    guard = 64
    scale = 1 << (n_words * 32 + guard)

    def acot(x: int) -> int:
        term = scale // x
        total = term
        k = 1
        x2 = x * x
        while term:
            term //= x2
            k += 2
            total += term // k if (k & 2) == 0 else -(term // k)
        return total

    pi_frac = (4 * (4 * acot(5) - acot(239)) - 3 * scale) >> guard
    words = [(pi_frac >> (32 * (n_words - 1 - i))) & 0xFFFFFFFF for i in range(n_words)]
    return tuple(words[:18]), tuple(tuple(words[18 + 256 * b : 18 + 256 * (b + 1)]) for b in range(4))


_PI_P_ARRAY, _PI_S_BOXES = _blowfish_pi_tables()


def _blowfish_encrypt_ecb_le(key: bytes, data: bytes) -> bytes:
    """Pure-Python Blowfish ECB encryption matching Netgear's little-endian telnetenabled."""
    if len(data) % 8 != 0:
        raise ValueError("Blowfish input must be a multiple of 8 bytes")
    key_iter = itertools.cycle(key)
    key_words = (_U4_BE.unpack(bytes(chunk))[0] for chunk in zip(key_iter, key_iter, key_iter, key_iter))
    p = [
        (p1 ^ k1, p2 ^ k2)
        for p1, p2, k1, k2 in zip(_PI_P_ARRAY[0::2], _PI_P_ARRAY[1::2], key_words, key_words)
    ]
    s = [list(box) for box in _PI_S_BOXES]
    s1, s2, s3, s4 = s

    def f(x: int) -> int:
        a = (s1[(x >> 24) & 0xFF] + s2[(x >> 16) & 0xFF]) & 0xFFFFFFFF
        return ((a ^ s3[(x >> 8) & 0xFF]) + s4[x & 0xFF]) & 0xFFFFFFFF

    def enc(left: int, right: int) -> tuple[int, int]:
        for p1, p2 in p[:-1]:
            left ^= p1
            right ^= f(left)
            right ^= p2
            left ^= f(right)
        p_pen, p_last = p[-1]
        return right ^ p_last, left ^ p_pen

    left = right = 0
    for idx in range(len(p)):
        left, right = enc(left, right)
        p[idx] = (left, right)
    for box in s:
        for idx in range(0, 256, 2):
            left, right = enc(left, right)
            box[idx], box[idx + 1] = left, right

    out = bytearray()
    for blk_l, blk_r in _U4_2_LE.iter_unpack(data):
        out.extend(_U4_2_LE.pack(*enc(blk_l, blk_r)))
    return bytes(out)


def build_magic_packet(mac: str, username: str, password: str) -> bytes:
    """Build the 0xB0-byte Netgear mode-2 (telnetenable2) UDP/23 unlock payload.

    Wire format: 16B MAC + 16B user + 80B password (0x70B cleartext), prefixed with its 16B MD5,
    zero-padded to 0xF8B, Blowfish-ECB-LE encrypted with "AMBIT_TELNET_ENABLE+" + sha256(password)
    (zero-padded to 0x100B), and truncated to 0xB0 bytes.
    """
    mac_bytes = normalize_mac(mac).encode("ascii")
    user_bytes = username.encode("utf-8")
    pw_bytes = password.encode("utf-8")
    if len(user_bytes) > 16:
        raise ValueError("Username exceeds 16 UTF-8 bytes")
    if len(pw_bytes) > 64:
        raise ValueError("Password exceeds 64 UTF-8 bytes")
    cleartext = (mac_bytes.ljust(0x10, b"\x00") + user_bytes.ljust(0x10, b"\x00") + pw_bytes.ljust(0x50, b"\x00"))[:0x70]
    payload = (hashlib.md5(cleartext).digest() + cleartext).ljust(0xF8, b"\x00")
    secret_key = ("AMBIT_TELNET_ENABLE+" + hashlib.sha256(pw_bytes).hexdigest().lower()).encode("ascii").ljust(0x100, b"\x00")
    return _blowfish_encrypt_ecb_le(secret_key, payload)[:0xB0]


def render_watchdog_script(config: WatchdogConfig) -> str:
    """Render eax80-monitor.sh with the active configuration substituted."""
    template = SCRIPT_TEMPLATE.read_text(encoding="utf-8")
    for placeholder, value in (
        ("__CONFIG_TAG__", config.config_tag),
        ("__TARGET__", config.target),
        ("__IFACE__", config.iface),
        ("__BOUNCE_TICKS__", str(config.bounce_ticks)),
        ("__REBOOT_TICKS__", str(config.reboot_ticks)),
    ):
        template = template.replace(placeholder, value)
    return template


def send_ntfy(url: str, title: str, message: str, priority: int = 3, tags: list[str] | None = None, timeout: int = 15) -> bool:
    """Send a notification to an ntfy endpoint URL (supports Basic or Bearer auth in URL)."""
    dest = urllib.parse.urlparse(url.strip())
    topic = dest.path.strip("/")
    if dest.scheme not in ("http", "https") or not dest.hostname or not topic:
        return False
    headers = {"Content-Type": "application/json", "User-Agent": "eax80-watchdog/1"}
    if dest.password is not None or dest.username is not None:
        user = urllib.parse.unquote(dest.username or "")
        pw = urllib.parse.unquote(dest.password or "")
        headers["Authorization"] = (
            "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode() if user else "Bearer " + pw
        )
    try:
        port_part = f":{dest.port}" if dest.port else ""
    except ValueError:
        return False
    host_part = f"[{dest.hostname}]" if ":" in dest.hostname else dest.hostname
    payload = {"topic": topic, "title": title[:250], "message": message[:3800], "priority": priority}
    if tags:
        payload["tags"] = list(tags)
    req = urllib.request.Request(
        f"{dest.scheme}://{host_part}{port_part}/",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status == 200
    except (OSError, urllib.error.URLError, ValueError):
        return False


def _tcp_probe(host: str, port: int, timeout: float = 2.0) -> str:
    """Return 'open', 'refused', or 'timeout' for a TCP port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "timeout"


def _send_magic_packet(host: str, payload: bytes, port: int = TELNET_PORT, timeout: float = 2.0) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, (host, port))
        try:
            return bool(sock.recvfrom(64)[0])
        except socket.timeout:
            return False


class _TelnetClient:
    """Minimal pure-stdlib telnet client for BusyBox utelnetd."""

    def __init__(self, host: str, port: int = TELNET_PORT, timeout: float = TELNET_TIMEOUT, sock=None):
        self._sock = sock if sock is not None else socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(0.6)
        self._seq = 0
        self._buf = bytearray()
        self._iac_state = 0  # 0=data, 1=saw IAC, 2=saw DO/DONT/WILL/WONT, 3=in SB, 4=in SB saw IAC
        self._iac_cmd = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        for fn in (lambda: self._sock.sendall(b"exit\n"), self._sock.close):
            try:
                fn()
            except OSError:
                pass

    def _consume_chunk(self, chunk: bytes) -> None:
        for b in chunk:
            if self._iac_state == 0:
                if b == _IAC:
                    self._iac_state = 1
                else:
                    self._buf.append(b)
            elif self._iac_state == 1:
                if b == _IAC:
                    self._buf.append(_IAC)
                    self._iac_state = 0
                elif b in (_WILL, _WONT, _DO, _DONT):
                    self._iac_cmd = b
                    self._iac_state = 2
                elif b == _SB:
                    self._iac_state = 3
                else:
                    self._iac_state = 0
            elif self._iac_state == 2:
                if self._iac_cmd == _DO:
                    self._sock.sendall(bytes((_IAC, _WONT, b)))
                elif self._iac_cmd == _WILL:
                    self._sock.sendall(bytes((_IAC, _DONT, b)))
                self._iac_state = 0
            elif self._iac_state == 3:
                if b == _IAC:
                    self._iac_state = 4
            elif self._iac_state == 4:
                self._iac_state = 0 if b == _SE else 3

    def _recv_until(self, markers: tuple[str, ...], max_wait: float = 4.0) -> tuple[str, str | None]:
        marker_bytes = tuple(m.encode("ascii") for m in markers)
        deadline = time.monotonic() + max_wait
        while True:
            for marker, mb in zip(markers, marker_bytes):
                idx = self._buf.find(mb)
                if idx != -1:
                    end_idx = idx + len(mb)
                    raw = bytes(self._buf[:end_idx])
                    del self._buf[:end_idx]
                    return raw.decode("utf-8", "replace"), marker
            if time.monotonic() >= deadline:
                raw = bytes(self._buf)
                self._buf.clear()
                return raw.decode("utf-8", "replace"), None
            try:
                chunk = self._sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                raise WatchdogError("EAX80 telnet connection closed unexpectedly")
            self._consume_chunk(chunk)

    def login(self, user: str, password: str) -> None:
        _, matched = self._recv_until(("login:", "\n# ", "\r\n# "), max_wait=4.0)
        if matched in ("\n# ", "\r\n# "):
            return
        if matched != "login:":
            raise WatchdogError("EAX80 telnet did not show login prompt")
        self._sock.sendall((user + "\n").encode("utf-8"))
        _, matched = self._recv_until(("Password:", "\n# ", "\r\n# ", "Login incorrect"), max_wait=4.0)
        if matched in ("\n# ", "\r\n# "):
            return
        if matched is None:
            raise WatchdogError("EAX80 telnet login timed out")
        if matched != "Password:":
            raise WatchdogError("EAX80 telnet login refused")
        self._sock.sendall((password + "\n").encode("utf-8"))
        _, matched = self._recv_until(("\n# ", "\r\n# ", "Login incorrect"), max_wait=4.0)
        if matched in ("\n# ", "\r\n# "):
            return
        if matched is None:
            raise WatchdogError("EAX80 telnet login timed out")
        raise WatchdogError("EAX80 telnet credentials refused")

    def run(self, command: str, wait: float = 4.0) -> str:
        self._seq += 1
        token = f"__WD_DONE_{self._seq}__"
        # Quote-split the sentinel so BusyBox PTY echo never matches the evaluated token.
        self._sock.sendall(f'{command}\necho __WD_"DONE_{self._seq}"__\n'.encode("utf-8"))
        out, matched = self._recv_until((f"\n{token}", f"\r\n{token}"), max_wait=wait)
        if matched is None:
            raise WatchdogError("EAX80 telnet command timed out")
        lines = []
        for line in out.replace("\r\n", "\n").splitlines():
            if line.strip() == token:
                break
            lines.append(line)
        return "\n".join(lines)


def _parse_action_events(log_output: str) -> list[tuple[str, str, str]]:
    events: set[tuple[str, str, str]] = set()
    for line in log_output.splitlines():
        m = _EVENT_TS_RE.match(line.strip())
        if not m:
            continue
        ts, etype, details = m.group(1), m.group(2), m.group(3).strip()
        if etype == "RECOVERED" and "bounced=1" not in details:
            continue
        events.add((ts, etype, details))
    return sorted(events)[-20:]


def _notify_new_events(config: WatchdogConfig, log_output: str, state: dict) -> int:
    events = _parse_action_events(log_output)
    cursor = state.get("last_event_ts")
    if cursor is None:
        state["last_event_ts"] = events[-1][0] if events else "0000-00-00T00:00:00Z"
        return 0
    new_events = [ev for ev in events if ev[0] > cursor]
    if not new_events or not config.ntfy_url:
        return 0
    lines = [f"{ts} {etype} {details}".strip() for ts, etype, details in new_events]
    if any(et == "ACTION_REBOOT" for _, et, _ in new_events):
        title, priority, tags = "EAX80 watchdog rebooted extender", 4, ["warning", "arrows_counterclockwise"]
    elif any(et == "ACTION_WIFI_BOUNCE" for _, et, _ in new_events):
        title, priority, tags = "EAX80 Wi-Fi freeze — watchdog bounced uplink", 3, ["wifi", "warning"]
    else:
        title, priority, tags = "EAX80 uplink recovered after bounce", 2, ["white_check_mark"]
    if send_ntfy(config.ntfy_url, title, "\n".join(lines), priority=priority, tags=tags):
        state["last_event_ts"] = new_events[-1][0]
        return len(new_events)
    return 0


def ensure_watchdog(config: WatchdogConfig, state: dict | None = None) -> str:
    """Ensure eax80-monitor.sh is installed with the configured settings and running."""
    if state is None:
        state = {}
    if time.monotonic() < state.get("retry_at", 0.0):
        raise WatchdogError("EAX80 telnet login backed off after refusal")

    enabled_telnet = False
    if _tcp_probe(config.host, TELNET_PORT) != "open":
        payload = build_magic_packet(config.mac, config.user, config.password)
        try:
            _send_magic_packet(config.host, payload, TELNET_PORT)
        except OSError as exc:
            raise WatchdogError(f"magic packet send failed ({type(exc).__name__})") from None
        time.sleep(0.5)
        if _tcp_probe(config.host, TELNET_PORT) != "open":
            raise WatchdogError("telnet did not open after magic packet")
        enabled_telnet = True

    probe_cmd = (
        f'h=$(grep \'^# WATCHDOG_CONFIG:\' {SCRIPT_PATH} 2>/dev/null | head -n 1); echo "HEADER=$h"; '
        'p=$(cat /tmp/eax80-monitor.pid 2>/dev/null); '
        'if [ -n "$p" ] && kill -0 "$p" 2>/dev/null && '
        'tr \'\\0\' \' \' < "/proc/$p/cmdline" 2>/dev/null | grep -q \'eax80-monitor.sh\'; then echo "PID=$p"; fi; '
        'u=$(awk \'{print int($1)}\' /proc/uptime 2>/dev/null); [ -n "$u" ] && echo "UPTIME=$u"; '
        f'[ -f {STOP_FILE_PATH} ] && echo STOPPED=1'
    )
    expected_header = f"# WATCHDOG_CONFIG: {config.config_tag}"

    try:
        with _TelnetClient(config.host, TELNET_PORT) as client:
            try:
                client.login(config.user, config.password)
            except WatchdogError as exc:
                if "refused" in str(exc):
                    state["retry_at"] = time.monotonic() + LOGIN_BACKOFF_SECONDS
                raise
            state.pop("retry_at", None)

            probe_kv = dict(
                line.strip().split("=", 1) for line in client.run(probe_cmd).splitlines() if "=" in line
            )
            pid_raw = probe_kv.get("PID", "")
            running_pid = pid_raw if pid_raw.isdigit() else None
            uptime_raw = probe_kv.get("UPTIME", "")
            uptime_s = int(uptime_raw) if uptime_raw.isdigit() else None
            prev_uptime = state.get("last_uptime_s")
            stopped = probe_kv.get("STOPPED") == "1"
            config_matches = probe_kv.get("HEADER", "").strip() == expected_header

            notified = 0
            if config.ntfy_url:
                log_out = client.run(
                    f"cat {USB_LOG_PATH}.1 {USB_LOG_PATH} {TMP_LOG_PATH} {PERSIST_EVENTS_PATH} 2>/dev/null "
                    "| grep -E ' (ACTION_WIFI_BOUNCE|ACTION_REBOOT|RECOVERED) ' "
                    "| tail -n 40 || true"
                )
                notified = _notify_new_events(config, log_out, state)
            notif_suffix = f"; notified={notified}" if notified else ""
            prefix = "telnet enabled; " if enabled_telnet else ""

            if stopped:
                if uptime_s is not None:
                    state["last_uptime_s"] = uptime_s
                return f"{prefix}stopped (STOP_MONITOR present){notif_suffix}"

            if config_matches and running_pid:
                if uptime_s is not None:
                    state["last_uptime_s"] = uptime_s
                return f"{prefix}ok (pid={running_pid}){notif_suffix}"

            action = "restarted"
            if not config_matches:
                script_body = render_watchdog_script(config).rstrip("\n") + "\n"
                client.run(
                    f"cat <<'__EAX80_WD_EOF__' > {SCRIPT_PATH}.tmp\n{script_body}__EAX80_WD_EOF__\n"
                    f"chmod 755 {SCRIPT_PATH}.tmp && mv -f {SCRIPT_PATH}.tmp {SCRIPT_PATH}",
                    wait=6.0,
                )
                client.run(
                    'p=$(cat /tmp/eax80-monitor.pid 2>/dev/null); '
                    'if [ -n "$p" ] && kill -0 "$p" 2>/dev/null && '
                    'tr \'\\0\' \' \' < "/proc/$p/cmdline" 2>/dev/null | grep -q \'eax80-monitor.sh\'; then '
                    'kill -TERM "$p" 2>/dev/null; sleep 1; kill -9 "$p" 2>/dev/null; fi; '
                    'rm -f /tmp/eax80-monitor.pid'
                )
                action = "deployed"

            client.run(f"trap '' HUP; {SCRIPT_PATH} </dev/null >/dev/null 2>&1 &", wait=3.0)
            time.sleep(1.0)
            verify_kv = dict(
                line.strip().split("=", 1) for line in client.run(probe_cmd).splitlines() if "=" in line
            )
            new_pid_raw = verify_kv.get("PID", "")
            new_pid = new_pid_raw if new_pid_raw.isdigit() else None
            if not new_pid:
                raise WatchdogError(f"watchdog did not stay running after {action}")
            if uptime_s is not None:
                state["last_uptime_s"] = uptime_s
            if action == "restarted" and config.ntfy_url:
                rebooted = uptime_s is not None and (
                    (prev_uptime is not None and uptime_s < prev_uptime) or uptime_s < 600
                )
                title = "EAX80 rebooted — watchdog re-armed" if rebooted else "EAX80 watchdog re-armed"
                detail = (
                    f"EAX80 ({config.host}) rebooted (uptime {uptime_s}s). Restarted {SCRIPT_PATH} (pid={new_pid})."
                    if rebooted
                    else f"Watchdog was not running on {config.host}. Restarted {SCRIPT_PATH} (pid={new_pid})."
                )
                send_ntfy(config.ntfy_url, title, detail, priority=3, tags=["warning", "arrows_counterclockwise"])
            return f"{prefix}{action} (pid={new_pid}){notif_suffix}"
    except WatchdogError:
        raise
    except OSError as exc:
        raise WatchdogError(f"telnet error ({type(exc).__name__})") from None


def _run_ensure(config: WatchdogConfig, state: dict, reason: str) -> bool:
    try:
        print(f"eax80-watchdog ({reason}): {ensure_watchdog(config, state)}", flush=True)
        return True
    except WatchdogError as exc:
        print(f"eax80-watchdog ({reason}): {exc}", file=sys.stderr, flush=True)
        return False
    except Exception as exc:
        print(f"eax80-watchdog ({reason}): unexpected error ({type(exc).__name__})", file=sys.stderr, flush=True)
        return False


def watch_loop(config: WatchdogConfig, state: dict | None = None, *, max_iterations: int | None = None) -> None:
    """Passively monitor EAX80 reachability and re-arm on reboot or bounce recovery."""
    if state is None:
        state = {}
    needs_sync = not _run_ensure(config, state, "startup")
    was_down = False
    tick = 0

    while max_iterations is None or tick < max_iterations:
        tick += 1
        time.sleep(WATCH_INTERVAL_SECONDS)
        if _tcp_probe(config.host, HTTP_PORT) != "open":
            if not was_down:
                was_down = True
                print(f"eax80-watchdog: {config.host}:{HTTP_PORT} unreachable; waiting for recovery", flush=True)
            continue

        if was_down:
            was_down = False
            telnet_state = _tcp_probe(config.host, TELNET_PORT)
            if telnet_state == "refused":
                needs_sync = not _run_ensure(config, state, "reboot")
                continue
            if telnet_state == "timeout":
                needs_sync = True
            elif config.ntfy_url:
                needs_sync = not _run_ensure(config, state, "recovery")
                continue

        if needs_sync and time.monotonic() >= state.get("retry_at", 0.0):
            needs_sync = not _run_ensure(config, state, "retry")
        elif tick % TELNET_CHECK_EVERY == 0 and _tcp_probe(config.host, TELNET_PORT) == "refused":
            needs_sync = not _run_ensure(config, state, "reboot")


def _read_secret_file(path: str, label: str) -> str:
    try:
        val = Path(path).read_text(encoding="utf-8").rstrip("\r\n")
    except (OSError, UnicodeDecodeError):
        raise ValueError(f"{label} file is not readable: {path}") from None
    if not val:
        raise ValueError(f"{label} file is empty: {path}")
    return val


def _parse_int(raw: str, name: str) -> int:
    try:
        return int(raw.strip())
    except ValueError:
        raise ValueError(f"{name} must be an integer (got {raw!r})") from None


def _build_config(args: argparse.Namespace) -> WatchdogConfig:
    if args.password_file:
        password = _read_secret_file(args.password_file, "Password")
    elif os.environ.get("EAX80_PASSWORD", "").strip():
        password = os.environ["EAX80_PASSWORD"].rstrip("\r\n")
    elif sys.stdin.isatty():
        password = getpass.getpass(f"EAX80 admin password ({args.user}@{args.host}): ").rstrip("\r\n")
    else:
        raise ValueError(
            "Password required in non-interactive mode: set --password-file, EAX80_PASSWORD_FILE, or EAX80_PASSWORD"
        )

    ntfy_url = args.ntfy_url
    if not ntfy_url and args.ntfy_url_file:
        ntfy_url = _read_secret_file(args.ntfy_url_file, "ntfy URL")

    return WatchdogConfig(
        host=args.host.strip(),
        mac=args.mac.strip(),
        user=args.user.strip(),
        password=password,
        target=args.target.strip() or "auto",
        iface=args.iface.strip() or "eth6",
        bounce_seconds=_parse_int(str(args.bounce_after), "BOUNCE_AFTER"),
        reboot_seconds=_parse_int(str(args.reboot_after), "REBOOT_AFTER"),
        ntfy_url=ntfy_url.strip() if ntfy_url else None,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NETGEAR EAX80 backhaul watchdog (default: install once and exit)")
    parser.add_argument("--host", default=os.environ.get("EAX80_HOST", ""), help="EAX80 LAN IP (env: EAX80_HOST)")
    parser.add_argument("--mac", default=os.environ.get("EAX80_MAC", ""), help="EAX80 base/LAN MAC (env: EAX80_MAC)")
    parser.add_argument("--user", default=os.environ.get("EAX80_USER") or "admin", help="EAX80 admin user (default: admin)")
    parser.add_argument("--password-file", default=os.environ.get("EAX80_PASSWORD_FILE", ""), help="Path to password file")
    parser.add_argument("--target", default=os.environ.get("PING_TARGET") or "auto", help="Ping target IPv4 or 'auto'")
    parser.add_argument("--iface", default=os.environ.get("UPLINK_IFACE") or "eth6", help="Uplink interface (default: eth6)")
    parser.add_argument("--bounce-after", default=os.environ.get("BOUNCE_AFTER") or "180", help="Seconds down before bounce")
    parser.add_argument("--reboot-after", default=os.environ.get("REBOOT_AFTER") or "900", help="Seconds down before reboot")
    parser.add_argument("--ntfy-url", default=os.environ.get("NTFY_URL", ""), help="Optional ntfy topic URL (prefer --ntfy-url-file if URL has credentials)")
    parser.add_argument("--ntfy-url-file", default=os.environ.get("NTFY_URL_FILE", ""), help="Path to ntfy topic URL file")
    parser.add_argument("--watch", action="store_true", help="Stay running and re-arm automatically after reboots")
    args = parser.parse_args(argv)

    try:
        cfg = _build_config(args)
    except ValueError as exc:
        print(f"eax80-watchdog: configuration error: {exc}", file=sys.stderr, flush=True)
        return 2

    def _stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    try:
        if args.watch:
            watch_loop(cfg)
            return 0
        return 0 if _run_ensure(cfg, {}, "install") else 1
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
