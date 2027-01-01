# netgear-eax80-watchdog

Automatic backhaul recovery watchdog for the **NETGEAR Nighthawk EAX80** (AX6000 Wi-Fi 6 Mesh Extender) running stock firmware (`V1.0.1.70_1.0.2`).

Zero external Python dependencies (Python 3.11+ standard library only).

## Why This Exists

Stock EAX80 firmware (`V1.0.1.70_1.0.2`, final official release) suffers from a wireless backhaul deadlock that makes the extender appear "frozen" for hours until power-cycled.

When the 5 GHz client uplink (`eth6` / `wl1`) briefly loses association with the upstream router, the Broadcom driver can get stuck in an `"association in progress"` state (`BCME -16`) while `cfg80211` / `wpa_supplicant` loops forever trying to scan:

```text
Not associated. Last associated with SSID: ""
wl1: scan request blocked for association in progress
wl1: wlc_iovar_ext: escan: BCME -16
CFG80211-ERROR) __wl_cfg80211_scan : Scan err = (-16), busy?-16
```

Linux and the 2.4 GHz AP remain alive during this deadlock, and cycling the 5 GHz interface (`wl -i eth6 down; sleep 3; wl -i eth6 up`) breaks the deadlock and restores the uplink in ~30–40 seconds without rebooting the extender.

> **Known trigger (WPA3-SAE):** On 5 GHz uplinks using **WPA3-SAE** (`key_mgmt=SAE`, `ieee80211w=2`), `wpa_supplicant`'s default 12-hour PMKSA lifetime (`dot11RSNAConfigPMKLifetime = 43,200s`, visible via `wpa_cli pmksa`) triggers a SAE re-authentication every 12 hours that reliably deadlocks the stock Broadcom `wl1` driver in `BCME -16`. On startup, `eax80-monitor.sh` checks whether `key_mgmt=SAE` is active on the uplink interface and, if so, raises `dot11RSNAConfigPMKLifetime` to `31536000` (1 year). Because the initial PMKSA is created at boot before the script starts, the uplink may still bounce once at the first 12-hour mark after a reboot; every PMKSA created afterward uses the 1-year lifetime, eliminating recurring 12-hour freezes (while leaving WPA2-PSK, Open, and 802.1X/Enterprise networks untouched). Switching the backhaul to **WPA2-PSK (AES)** also avoids SAE PMKSA expiration entirely.

## How It Works

The repo consists of two small, readable files:

- **[`eax80-monitor.sh`](eax80-monitor.sh)** — Runs on the EAX80 at `/data/eax80-monitor.sh`. On startup, if the uplink uses WPA3-SAE (`key_mgmt=SAE`), it extends `wpa_supplicant`'s `dot11RSNAConfigPMKLifetime` from 12 hours to 1 year to prevent recurring 12-hour PMKSA re-auth deadlocks (no-op on WPA2-PSK/Enterprise). Every 60 seconds it pings the upstream gateway (`PING_TARGET=auto` detects the default gateway from `route -n`), with a 180-second post-boot grace period before taking action:
  - After **`BOUNCE_AFTER`** seconds (default `180` = 3 min / 3 failed checks): bounces the 5 GHz uplink (`wl -i eth6 down; sleep 3; wl -i eth6 up`).
  - After **`REBOOT_AFTER`** seconds (default `900` = 15 min / 15 failed checks): runs `/sbin/reboot` as a fallback.
  - Logs state transitions (`START`, `FAIL`, `ACTION_WIFI_BOUNCE`, `ACTION_REBOOT`, `RECOVERED`) to an attached USB drive (`/var/tmp/mnt/usb0/part1/eax80-monitor/monitor.log`, rotated at 5 MB) or falls back to capped `/tmp/eax80-monitor.log` + `/data/eax80-monitor.events` when no USB drive is attached.
- **[`eax80_watchdog.py`](eax80_watchdog.py)** — Runs on any host on your LAN. Sends Netgear's mode-2 UDP/23 magic packet (if telnet isn't already open), atomically installs `eax80-monitor.sh` to `/data`, verifies it's running, and exits.

### Files & Network Footprint

- **Files written on the EAX80:** `/data/eax80-monitor.sh`, `/tmp/eax80-monitor.pid`, and logs (`/var/tmp/mnt/usb0/part1/eax80-monitor/monitor.log` if USB is attached, otherwise `/tmp/eax80-monitor.log` + `/data/eax80-monitor.events`). After a reboot without `--watch`, `/data/eax80-monitor.sh` remains dormant on `/data` (not executed on boot).
- **Network traffic:** Strictly LAN traffic to the configured EAX80 (`UDP/23`, `TCP/23`, `TCP/80`) and ICMP pings from the EAX80 to your gateway. No external connections are made unless `--ntfy-url` / `NTFY_URL_FILE` is configured.
- **Credential refusal safety:** If the EAX80 rejects telnet credentials, `--watch` backs off for 1 hour before retrying.

## Finding the Right MAC Address

Netgear's `telnetenabled` validates against the extender's **base / LAN bridge MAC (`lan_hwaddr`)**, which is often **not** the 5 GHz or 2.4 GHz radio MAC shown in your router's client table.

On an EAX80, if your 5 GHz MAC ends in `:A0` and 2.4 GHz ends in `:A2`, the base/LAN MAC is typically `:A1` (printed on the device label or visible as the Virtual MAC in the extender UI).

## Quick Start

### 1. One-Shot Install (Default)

Run once after setup or whenever the EAX80 is power-cycled. You'll be prompted securely for the admin password:

```bash
python3 eax80_watchdog.py --host 192.168.1.250 --mac AA:BB:CC:DD:EE:FF
```

### 2. Optional Watcher (`--watch` or Docker Compose)

Because the EAX80's root filesystem is read-only SquashFS with no user boot hook, `/data/eax80-monitor.sh` persists on `/data` across reboots but must be restarted after a power outage or fallback reboot.

Run with `--watch` (or via Docker Compose) on an always-on LAN host to re-arm automatically:

- Uses a lightweight 2-minute TCP/80 heartbeat and checks TCP/23 (`ConnectionRefusedError` = exact reboot detection) on recovery and once per hour — zero periodic telnet logins while healthy (if `--ntfy-url` is set, it also logs in after a non-reboot outage recovery to forward bounce alerts).
- Optionally sends [ntfy](https://ntfy.sh/) alerts when a bounce, reboot, or recovery occurs.

```bash
python3 eax80_watchdog.py --host 192.168.1.250 --mac AA:BB:CC:DD:EE:FF --password-file ./eax80_password --watch
```

Or with Docker Compose: copy `compose.example.yaml` to `compose.yaml`, put your EAX80 password in `./secrets/eax80_password`, and run:

```bash
docker compose up -d
```

## Options

All options can be passed as CLI flags or environment variables:

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--host` | `EAX80_HOST` | *(required)* | LAN IP address of the EAX80 |
| `--mac` | `EAX80_MAC` | *(required)* | Base / LAN bridge MAC (`lan_hwaddr`), with or without colons |
| `--password-file` | `EAX80_PASSWORD_FILE` | *(prompted in TTY)* | Path to file containing the EAX80 admin password (or `EAX80_PASSWORD` env) |
| `--user` | `EAX80_USER` | `admin` | EAX80 web/admin username (up to 16 bytes) |
| `--target` | `PING_TARGET` | `auto` | IPv4 address to ping from the EAX80, or `auto` for its default gateway |
| `--iface` | `UPLINK_IFACE` | `eth6` | Broadcom wireless uplink interface (`eth6` = 5 GHz, `eth5` = 2.4 GHz) |
| `--bounce-after` | `BOUNCE_AFTER` | `180` | Seconds unreachable before bouncing `UPLINK_IFACE` |
| `--reboot-after` | `REBOOT_AFTER` | `900` | Seconds unreachable before rebooting the EAX80 |
| `--ntfy-url` / `--ntfy-url-file` | `NTFY_URL` / `NTFY_URL_FILE` | *(optional)* | ntfy topic URL (prefer `--ntfy-url-file` / `NTFY_URL_FILE` if the URL contains credentials) |
| `--watch` | — | *(off)* | Stay running and automatically re-arm after reboots |

## Security Notice

- **Plaintext LAN telnet:** Stock EAX80 firmware has no SSH server. This tool enables Netgear's built-in root telnet daemon (`utelnetd` on `TCP/23`) via the mode-2 UDP/23 magic packet and logs in with your EAX80 admin password in cleartext on your LAN without TLS or host verification.
- **Telnet stays open until reboot:** Netgear's `telnetenabled` daemon is one-shot per boot, so `utelnetd` remains open on `TCP/23` until the extender reboots.
- Use only on a trusted private LAN.

## Stopping or Disabling

- **Stop the watchdog script (if a USB drive is attached):** Create `/var/tmp/mnt/usb0/part1/STOP_MONITOR` on the EAX80's USB drive (the script exits on its next tick, and `--watch` leaves it stopped).
- **Disable completely:** Stop `--watch` (if used) and **reboot the EAX80**.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

GNU Affero General Public License v3.0 (AGPL-3.0) — see [LICENSE](LICENSE).
