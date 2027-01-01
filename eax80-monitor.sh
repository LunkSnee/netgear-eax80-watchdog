#!/bin/sh
# WATCHDOG_CONFIG: __CONFIG_TAG__
# NETGEAR EAX80 backhaul watchdog (BCME -16 uplink deadlock workaround).
trap '' HUP

USB_MNT="/var/tmp/mnt/usb0/part1"
USB_LOG_FILE="$USB_MNT/eax80-monitor/monitor.log"
TMP_LOG_FILE="/tmp/eax80-monitor.log"
PERSIST_EVENTS="/data/eax80-monitor.events"
PID_FILE="/tmp/eax80-monitor.pid"
STOP_FILE="$USB_MNT/STOP_MONITOR"

CONFIG_TARGET="__TARGET__"
IFACE="__IFACE__"
INTERVAL=60
BOUNCE_TICKS=__BOUNCE_TICKS__
REBOOT_TICKS=__REBOOT_TICKS__
GRACE_UPTIME=180
MAX_USB_BYTES=5242880

is_running_watchdog() {
    [ -n "$1" ] || return 1
    [ "$1" != "$$" ] || return 1
    kill -0 "$1" 2>/dev/null || return 1
    tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q "eax80-monitor.sh"
}

if [ -f "$PID_FILE" ]; then
    OLD_PID=$(cat "$PID_FILE" 2>/dev/null)
    if is_running_watchdog "$OLD_PID"; then
        exit 0
    fi
fi
echo "$$" > "$PID_FILE"

cleanup() {
    [ "$(cat "$PID_FILE" 2>/dev/null)" = "$$" ] && rm -f "$PID_FILE"
    exit 0
}
trap cleanup INT TERM

usb_ready() {
    grep -q " $USB_MNT " /proc/mounts 2>/dev/null
}

ts() {
    date -u "+%Y-%m-%dT%H:%M:%SZ"
}

resolve_target() {
    if [ "$CONFIG_TARGET" != "auto" ]; then
        echo "$CONFIG_TARGET"
        return
    fi
    # Default route (0.0.0.0) with Gateway flag (G), excluding 0.0.0.0 and loopback.
    route -n 2>/dev/null | awk '$1=="0.0.0.0" && $2!="0.0.0.0" && $2!~/^127\./ && $4~/G/ {print $2; exit}'
}

append_capped() {
    file="$1"
    line="$2"
    max_lines="$3"
    keep_lines="$4"
    echo "$line" >> "$file"
    lines=$(wc -l < "$file" 2>/dev/null | awk '{print $1}')
    if [ "${lines:-0}" -gt "$max_lines" ]; then
        (tail -n "$keep_lines" "$file" > "$file.tmp" && mv -f "$file.tmp" "$file") || rm -f "$file.tmp"
    fi
}

log_line() {
    if usb_ready; then
        mkdir -p "$USB_MNT/eax80-monitor"
        if [ -f "$USB_LOG_FILE" ]; then
            sz=$(wc -c < "$USB_LOG_FILE" 2>/dev/null | awk '{print $1}')
            if [ "${sz:-0}" -gt "$MAX_USB_BYTES" ]; then
                mv -f "$USB_LOG_FILE" "$USB_LOG_FILE.1" 2>/dev/null
            fi
        fi
        echo "$1" >> "$USB_LOG_FILE"
        sync
    else
        append_capped "$TMP_LOG_FILE" "$1" 200 120
    fi
}

log_action() {
    log_line "$1"
    if ! usb_ready; then
        append_capped "$PERSIST_EVENTS" "$1" 40 20
        sync
    fi
}

# On WPA3-SAE uplinks, wpa_supplicant's default 12-hour PMKSA lifetime (43,200s) triggers
# SAE re-authentication that can deadlock the Broadcom wl1 driver in BCME -16. Extending
# dot11RSNAConfigPMKLifetime to 1 year prevents recurring 12-hour freezes on subsequent
# PMKSA entries while leaving WPA2-PSK and 802.1X/Enterprise uplinks untouched.
if [ -S "/var/run/wl1_wpa_supplicant/$IFACE" ] && \
   wpa_cli -p /var/run/wl1_wpa_supplicant -i "$IFACE" status 2>/dev/null | grep -q '^key_mgmt=SAE'; then
    wpa_cli -p /var/run/wl1_wpa_supplicant -i "$IFACE" set dot11RSNAConfigPMKLifetime 31536000 >/dev/null 2>&1
fi

log_line "$(ts) START pid=$$ target=$CONFIG_TARGET iface=$IFACE bounce=${BOUNCE_TICKS}ticks reboot=${REBOOT_TICKS}ticks"

STATE="INIT"
FAIL_COUNT=0
BOUNCED=0
LAST_TARGET=""

while true; do
    if [ -f "$STOP_FILE" ]; then
        log_line "$(ts) STOP_FILE_DETECTED exiting"
        cleanup
    fi

    NOW=$(ts)
    UP=$(awk '{print int($1)}' /proc/uptime 2>/dev/null)
    [ -z "$UP" ] && UP=0

    TARGET=$(resolve_target)
    if [ -n "$TARGET" ]; then
        LAST_TARGET="$TARGET"
    else
        TARGET="$LAST_TARGET"
    fi

    if [ -n "$TARGET" ] && ping -c 2 -W 2 "$TARGET" >/dev/null 2>&1; then
        if [ "$STATE" = "DOWN" ]; then
            msg="$NOW RECOVERED after=${FAIL_COUNT}ticks bounced=$BOUNCED up=${UP}s target=$TARGET"
            if [ "$BOUNCED" -eq 1 ]; then
                log_action "$msg"
            else
                log_line "$msg"
            fi
        fi
        STATE="UP"
        FAIL_COUNT=0
        BOUNCED=0
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        if [ "$STATE" != "DOWN" ]; then
            log_line "$NOW FAIL count=$FAIL_COUNT up=${UP}s target=${TARGET:-NONE}"
        fi
        STATE="DOWN"

        if [ "$UP" -ge "$GRACE_UPTIME" ]; then
            if [ "$FAIL_COUNT" -ge "$BOUNCE_TICKS" ] && [ "$BOUNCED" -eq 0 ]; then
                BOUNCED=1
                log_action "$NOW ACTION_WIFI_BOUNCE $IFACE after=${FAIL_COUNT}ticks up=${UP}s"
                wl -i "$IFACE" down 2>/dev/null
                sleep 3
                wl -i "$IFACE" up 2>/dev/null
            elif [ "$FAIL_COUNT" -ge "$REBOOT_TICKS" ]; then
                log_action "$NOW ACTION_REBOOT after=${FAIL_COUNT}ticks up=${UP}s"
                sync
                sleep 2
                /sbin/reboot
                exit 0
            fi
        fi
    fi

    sleep "$INTERVAL"
done
