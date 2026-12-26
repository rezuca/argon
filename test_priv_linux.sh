#!/bin/sh
# Argon v1.0.0 — Privileged Linux verification script
# Run as root on a standard Linux host with overlayfs, cgroups v2, and iptables:
#   sudo sh ./test_priv_linux.sh [ext_if]
set -eu

EXT_IF="${1:-eth0}"
SUBNET="${2:-10.88.0.0/16}"
WORK="/tmp/argon_priv_test_$$"
MERGED="$WORK/merged"

cleanup() {
    umount "$MERGED" 2>/dev/null || true
    if command -v iptables >/dev/null 2>&1; then
        iptables -t nat -D POSTROUTING -s "$SUBNET" -o "$EXT_IF" -j MASQUERADE 2>/dev/null || true
    fi
    rm -rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run with sudo on a standard Linux host (uid=0 required)."
    exit 1
fi

echo "=== 1. Building Argon v1.0.0 ==="
make clean && make && make shared

echo "=== 2. Preparing writable overlayfs + static probe ==="
mkdir -p "$WORK/lower/bin" "$WORK/lower/proc" "$WORK/lower/dev" "$WORK/lower/etc" "$WORK/lower/tmp"
mkdir -p "$WORK/upper" "$WORK/work" "$MERGED"
cat > "$WORK/probe.c" << 'EOF'
#include <stdio.h>
#include <unistd.h>
int main(void) {
    FILE *f = fopen("/tmp/cow_write.txt", "w");
    if (!f) { perror("cow write"); return 2; }
    fputs("OVERLAY_COW_OK\n", f);
    fclose(f);
    printf("PID=%d UID=%d COW_WRITE=OK\n", getpid(), getuid());
    return 0;
}
EOF
cc -O2 -static "$WORK/probe.c" -o "$WORK/lower/bin/probe"

echo "=== 3. Running overlayfs + cgroups v2 container ==="
./argon-boot \
    --lower "$WORK/lower" --upper "$WORK/upper" --work "$WORK/work" \
    --rootfs "$MERGED" \
    --cgroup argon_priv_test \
    --mem-mb 64 --cpu 50 --pids 32 \
    --hostname argon-priv \
    --bench \
    -- /bin/probe

echo "=== 4. Checking copy-on-write upper layer ==="
test -f "$WORK/upper/tmp/cow_write.txt" && echo "[ok] upper layer captured cow_write.txt"
test ! -f "$WORK/lower/tmp/cow_write.txt" && echo "[ok] lower layer remained untouched"

echo "=== 5. Checking cgroups v2 files ==="
CG="/sys/fs/cgroup/argon/argon_priv_test"
if [ -d "$CG" ]; then
    echo "[ok] cgroup dir created: $CG"
    for f in memory.max cpu.max pids.max; do
        [ -f "$CG/$f" ] && printf "     %s = %s\n" "$f" "$(cat "$CG/$f")"
    done
else
    echo "[warn] $CG not created (check cgroup v2 delegation)"
fi

echo "=== 6. Checking iptables NAT helper ==="
if command -v iptables >/dev/null 2>&1; then
    ./argon-boot --setup-nat "$SUBNET" "$EXT_IF"
else
    echo "[warn] iptables not installed; skipping NAT test"
fi

echo "=== privileged Linux suite complete ==="
