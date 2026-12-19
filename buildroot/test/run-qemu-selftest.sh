#!/bin/sh
# Boots a built image in QEMU with tamagaki.selftest=1 and checks the result.
#
#   run-qemu-selftest.sh <images dir> [timeout seconds]
#
# Needs qemu-system-aarch64 and python3 on the host.
set -eu

images=${1:?usage: $0 <images dir> [timeout]}
timeout=${2:-900}
log=${SELFTEST_LOG:-selftest.log}

www=$(mktemp -d)
trap 'kill "$http_pid" 2>/dev/null; rm -rf "$www"' EXIT
printf ok > "$www/ok"
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$www" >/dev/null 2>&1 &
http_pid=$!
sleep 1

set +e
timeout "$timeout" qemu-system-aarch64 -M virt -cpu cortex-a53 -smp 2 -m 512 \
	-nographic -no-reboot \
	-kernel "$images/Image" \
	-append "rootwait root=/dev/vda console=ttyAMA0 tamagaki.selftest=1" \
	-netdev user,id=eth0 -device virtio-net-device,netdev=eth0 \
	-drive file="$images/rootfs.ext4",if=none,format=raw,id=hd0,snapshot=on \
	-device virtio-blk-device,drive=hd0 </dev/null 2>&1 | tee "$log"
set -e

grep -q 'TAMAGAKI-SELFTEST: PASS' "$log" && ! grep -q 'selftest: FAIL' "$log"
