#!/bin/sh
# Checks that every "CONFIG_X=y" line of a fragment ended up in a kernel
# .config (Buildroot does not report options that Kconfig dropped).
#
#   check-kernel-config.sh <fragment> <kernel .config>
set -eu
fragment=${1:?usage: $0 <fragment> <.config>}
config=${2:?usage: $0 <fragment> <.config>}
missing=0
for opt in $(grep -E '^CONFIG_[A-Z0-9_]+=y$' "$fragment"); do
	if ! grep -qxF "$opt" "$config"; then
		echo "missing in kernel config: $opt"
		missing=1
	fi
done
grep '^CONFIG_PAHOLE_VERSION=' "$config" || echo "CONFIG_PAHOLE_VERSION not set (pahole not found when configuring)"
[ "$missing" -eq 0 ] && echo "kernel config: all options from $(basename "$fragment") are set"
exit "$missing"
