#!/usr/bin/env sh
# Argon (Ar, 18) vs Docker cold-start benchmark helper
set -eu

ROOTFS="${1:-./rootfs}"
RUNS=5

echo "=== Argon cold-start ($RUNS runs) ==="
i=1
while [ "$i" -le "$RUNS" ]; do
  ./argon-boot --rootfs "$ROOTFS" --rootless --proot-fallback --bench -- /bin/sh -c "true" 2>&1 | grep argon-bench || true
  i=$((i + 1))
done

if command -v docker >/dev/null 2>&1; then
  echo "=== Docker cold-start ($RUNS runs) ==="
  i=1
  while [ "$i" -le "$RUNS" ]; do
    t0=$(date +%s%3N)
    docker run --rm alpine:3.20 /bin/sh -c "true" >/dev/null 2>&1 || true
    t1=$(date +%s%3N)
    echo "[docker-bench] elapsed=$((t1 - t0)) ms"
    i=$((i + 1))
  done
else
  echo "docker not installed on this host — skipping docker comparison"
fi
