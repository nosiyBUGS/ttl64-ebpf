#!/system/bin/sh
# Keep an eBPF tc egress filter attached to cellular interfaces (raw-IP ccmni*).
# The program rewrites IPv4 TTL and IPv6 Hop Limit to 64 and updates the IPv4
# header checksum. Rollback: remove this module, then reboot; or run uninstall.sh.

MODDIR=${0%/*}
TC=/system/bin/tc
BPF_PIN=/sys/fs/bpf/ttl64
LOADER=$MODDIR/ttl64_loader
LOG=/data/local/tmp/ttl64_ebpf.log
PIDFILE=/data/local/tmp/ttl64_ebpf.pid
PREF=49160

log_msg() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG" 2>/dev/null
}

on_exit() {
    code=$1
    cur=$(cat "$PIDFILE" 2>/dev/null)
    [ "$cur" = "$$" ] && rm -f "$PIDFILE"
    log_msg "service exited pid=$$ code=$code"
}
trap 'on_exit $?' 0
trap '' HUP

# Single-instance guard: ignore stale PID files, but refuse to start a second
# loop when the recorded PID is still a live ttl64_ebpf/service.sh process.
oldpid=$(cat "$PIDFILE" 2>/dev/null)
if [ -n "$oldpid" ] && [ "$oldpid" != "$$" ] && [ -r "/proc/$oldpid/cmdline" ]; then
    if grep -aq 'ttl64_ebpf/service.sh' "/proc/$oldpid/cmdline" 2>/dev/null; then
        log_msg "another instance is already running pid=$oldpid; exit pid=$$"
        exit 0
    fi
fi

echo $$ > "$PIDFILE" 2>/dev/null
log_msg "service started pid=$$"

ensure_pinned() {
    [ -e "$BPF_PIN" ] && return 0
    if [ -x "$LOADER" ]; then
        if "$LOADER" "$BPF_PIN" >> "$LOG" 2>&1; then
            log_msg "loaded eBPF program to $BPF_PIN"
        else
            log_msg "loader failed"
        fi
    else
        log_msg "loader missing or not executable: $LOADER"
    fi
}

ensure_filter() {
    dev=$1
    [ -e "/sys/class/net/$dev" ] || return 0
    # Some cellular links (e.g. ccmni0) report operstate=unknown while IFF_UP
    # (flags bit 0) is set and the link is usable. Require IFF_UP rather than
    # operstate=up, so operstate=unknown links are not skipped and truly down
    # interfaces (flags without bit 0) are not touched.
    flags=$(cat "/sys/class/net/$dev/flags" 2>/dev/null)
    [ -n "$flags" ] || return 0
    [ $((flags & 1)) -eq 1 ] || return 0
    if ! "$TC" qdisc show dev "$dev" 2>/dev/null | grep -q 'clsact'; then
        if "$TC" qdisc add dev "$dev" clsact >> "$LOG" 2>&1; then
            log_msg "added clsact qdisc on $dev"
        else
            log_msg "failed to add clsact qdisc on $dev"
        fi
    fi
    if ! "$TC" filter show dev "$dev" egress 2>/dev/null | grep -q "pref $PREF"; then
        if "$TC" filter add dev "$dev" egress pref "$PREF" bpf da object-pinned "$BPF_PIN" >> "$LOG" 2>&1; then
            log_msg "attached filter pref $PREF on $dev"
        else
            log_msg "failed to attach filter pref $PREF on $dev"
        fi
    fi
}

# Wait for bpffs to be available.
i=0
while [ ! -d /sys/fs/bpf ] && [ "$i" -lt 60 ]; do
    sleep 1
    i=$((i + 1))
done

while true; do
    [ -d "$MODDIR" ] || exit 0
    [ -e "$MODDIR/disable" ] && exit 0
    ensure_pinned
    if [ -e "$BPF_PIN" ]; then
        for p in /sys/class/net/ccmni[0-9]*; do
            [ -e "$p" ] || continue
            ensure_filter "${p##*/}"
        done
    fi
    sleep 2
done
