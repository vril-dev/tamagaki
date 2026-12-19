tamagaki on QEMU aarch64 "virt"

Build (from a Buildroot 2025.02.x checkout, output outside this repository):

  make -C /path/to/buildroot BR2_EXTERNAL=/path/to/tamagaki/buildroot \
      O=/path/to/output tamagaki_qemu_aarch64_defconfig
  make -C /path/to/output

Run:

  qemu-system-aarch64 -M virt -cpu cortex-a53 -smp 2 -m 512 -nographic \
      -kernel output/images/Image \
      -append "rootwait root=/dev/vda console=ttyAMA0" \
      -netdev user,id=eth0 -device virtio-net-device,netdev=eth0 \
      -drive file=output/images/rootfs.ext4,if=none,format=raw,id=hd0 \
      -device virtio-blk-device,drive=hd0

Log in as root (no password). tamagakid starts at boot on eth0 with
/etc/tamagaki/tamagakid.conf (copied from the example on first boot).
