#!/bin/bash
# Copyright (C) 2026 DiamaneOS
# SPDX-License-Identifier: Apache-2.0
#
# The fsvm host tests and the guest self test under QEMU, in a tree set up with lunch:
#   vendor/diamaneos/fsvm/hosttests.sh [LOG_DIR]
# Builds every host test module of Android.bp and fuzz/Android.bp and the self test initramfs, runs each test from
# its own folder, then guest/selftest_harness.py with the tree's guest kernel and QEMU. One line per test, exit status
# 0 when all passed.
set -u
here=$(cd "$(dirname "$0")" && pwd)
top=${ANDROID_BUILD_TOP:?run lunch first}
out=${OUT_DIR:-out}
case $out in /*) ;; *) out=$top/$out ;; esac
logs=${1:-$(mktemp -d)}
mkdir -p "$logs"
tests=$(awk '/^(cc|rust)_test_host \{/ { t = 1 } t && /^ *name:/ { gsub(/[",]/, "", $2); print $2; t = 0 }' \
	"$here/Android.bp" "$here/fuzz/Android.bp")
[ -n "$tests" ] || { echo "HOSTTESTS no test module found in Android.bp or fuzz/Android.bp"; exit 2; }
(cd "$top" && build/soong/soong_ui.bash --make-mode $tests fsvm_guest_initrd_selftest) > "$logs/build.log" 2>&1 ||
	{ echo "HOSTTESTS build failed, see $logs/build.log"; exit 2; }
failed=0 ran=0
for n in $tests; do
	b=$out/host/linux-x86/testcases/$n/x86_64/$n
	if [ ! -x "$b" ]; then
		echo "HOSTTEST $n missing: $b"
		failed=$((failed + 1))
		continue
	fi
	ran=$((ran + 1))
	(cd "$(dirname "$b")" && timeout 900 "./$n") > "$logs/$n.log" 2>&1
	r=$?
	echo "HOSTTEST $n rc $r"
	[ $r = 0 ] || failed=$((failed + 1))
done
initrd=$out/soong/.intermediates/$(realpath --relative-to="$top" "$here")/fsvm_guest_initrd_selftest/gen/fsvm_initrd_selftest.img
python3 -I "$here/guest/selftest_harness.py" \
	--qemu "$top/prebuilts/android-emulator/trusty-x86_64/bin/qemu-system-aarch64" \
	--kernel "$top/packages/modules/Virtualization/guest/diamaneos/kernel/arm64/Image" \
	--initrd "$initrd" --work "$logs/selftest" > "$logs/selftest.log" 2>&1 || failed=$((failed + 1))
tail -n 1 "$logs/selftest.log"
echo "HOSTTESTS $ran of $(echo $tests | wc -w) ran, $failed failed (logs: $logs)"
[ $failed = 0 ]
