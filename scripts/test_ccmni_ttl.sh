#!/system/bin/sh
# Capture outgoing packets on a cellular interface while sending a ping with
# a deliberately non-64 TTL. Usage: sh test_ccmni_ttl.sh [iface] [target]
DEV=${1:-ccmni1}
TARGET=${2:-223.5.5.5}
OUT=/data/local/tmp/ttl64_capture_$$.txt

rm -f "$OUT"
tcpdump -i "$DEV" -n -v -c 3 ip > "$OUT" 2>&1 &
TPID=$!
sleep 1
ping -I "$DEV" -t 100 -c 1 -W 2 "$TARGET" >/dev/null 2>&1
sleep 2
kill "$TPID" 2>/dev/null
cat "$OUT"
rm -f "$OUT"
