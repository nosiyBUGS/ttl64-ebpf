#!/system/bin/sh
# Magisk module "Action" button: restart the TTL64 service and show a short status.
MODDIR=${0%/*}
PIDFILE=/data/local/tmp/ttl64_ebpf.pid
LOG=/data/local/tmp/ttl64_ebpf.log
TC=/system/bin/tc
PREF=49160

log_msg() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$LOG" 2>/dev/null
}

oldpid=$(cat "$PIDFILE" 2>/dev/null)
log_msg "action: restart requested oldpid=${oldpid:-none}"
echo "正在重启 TTL64 服务..."

if [ -n "$oldpid" ] && [ -r "/proc/$oldpid/cmdline" ] && grep -aq 'ttl64_ebpf/service.sh' "/proc/$oldpid/cmdline" 2>/dev/null; then
    kill "$oldpid" 2>/dev/null
    i=0
    while [ -d "/proc/$oldpid" ] && [ "$i" -lt 10 ]; do
        sleep 1
        i=$((i + 1))
    done
    if [ -d "/proc/$oldpid" ]; then
        kill -9 "$oldpid" 2>/dev/null
        sleep 1
    fi
    if [ -d "/proc/$oldpid" ]; then
        echo "无法停止旧服务 pid=$oldpid，已取消重启。"
        log_msg "action: failed to stop old pid=$oldpid"
        exit 1
    fi
fi
rm -f "$PIDFILE" 2>/dev/null

if [ -e "$MODDIR/disable" ]; then
    echo "模块已禁用（存在 disable 文件），未启动服务。"
    log_msg "action: module disabled; abort"
    exit 0
fi

setsid sh "$MODDIR/service.sh" </dev/null >/dev/null 2>&1 &

i=0
newpid=
while [ "$i" -lt 15 ]; do
    sleep 1
    newpid=$(cat "$PIDFILE" 2>/dev/null)
    if [ -n "$newpid" ] && [ -r "/proc/$newpid/cmdline" ]; then
        break
    fi
    newpid=
    i=$((i + 1))
done

if [ -z "$newpid" ]; then
    echo "服务启动失败，请查看 $LOG"
    log_msg "action: restart failed (no new pid)"
    exit 1
fi

sleep 2
echo "服务已重启: pid=$newpid"
found=0
for p in /sys/class/net/ccmni[0-9]*; do
    [ -e "$p" ] || continue
    dev=${p##*/}
    if "$TC" filter show dev "$dev" egress 2>/dev/null | grep -q "pref $PREF"; then
        echo "  $dev: filter 已挂载"
        found=1
    fi
done
[ "$found" -eq 1 ] || echo "  暂无已激活的 ccmni* filter（接口就绪后会自动挂载）"
echo "最近日志:"
tail -n 4 "$LOG" 2>/dev/null
log_msg "action: restarted pid=$newpid"
exit 0
