#!/system/bin/sh
# Remove our egress filters and unpin the eBPF program. Does not delete the
# vendor clsact qdisc/ingress filter on ccmni0.
TC=/system/bin/tc
PIDFILE=/data/local/tmp/ttl64_ebpf.pid
if [ -f "$PIDFILE" ]; then
    kill "$(cat "$PIDFILE")" 2>/dev/null
    rm -f "$PIDFILE"
fi
for p in /sys/class/net/ccmni[0-9]*; do
    [ -e "$p" ] || continue
    dev=${p##*/}
    "$TC" filter del dev "$dev" egress pref 49160 2>/dev/null
done
rm -f /sys/fs/bpf/ttl64 2>/dev/null
exit 0
