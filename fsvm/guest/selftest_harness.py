#!/usr/bin/env python3
# Copyright (C) 2026 DiamaneOS
# SPDX-License-Identifier: Apache-2.0
"""The guest's self test on the guest kernel, under QEMU (TCG: no KVM, vsock or pvmfw needed).

  selftest_harness.py --qemu QEMU_SYSTEM_AARCH64 --kernel Image --initrd fsvm_initrd_selftest.img --work DIR

For each case the VM formats a blank disk as FAT32 or exFAT, mounts it and runs `selftest()` in
guest/fsvm_guest.c: a folder of 2000 names listed through READDIR pages while each listed name is deleted, a
file written, read back and kept through its handle after its name went, the volume unmounted clean. The guest
kernel drives no console of QEMU's virt board, so the VM writes its log to a second disk (fsvm.logdisk=1), read
here once it is off. Exit status 0 when every case passed.
"""
import argparse
import os
import subprocess
import sys

DISK_BYTES = 256 << 20
LOG_BYTES = 1 << 20
CASES = (('fat32', 1), ('exfat', 2))
EXPECTED = ('fsvm: selftest format 0',
            'fsvm: selftest mount 0',
            'fsvm: selftest listing 2000 of 2000 names in',
            'fsvm: selftest result ok',
            'fsvm: selftest unmount 0')


def run_case(args, name, kind):
    disk = os.path.join(args.work, name + '.img')
    log = os.path.join(args.work, name + '.log')
    for path, size in ((disk, DISK_BYTES), (log, LOG_BYTES)):
        with open(path, 'wb') as f:
            f.truncate(size)
    cmd = [args.qemu, '-M', 'virt,gic-version=3', '-cpu', 'max', '-smp', '1', '-m', '512', '-accel', 'tcg',
           '-display', 'none', '-nodefaults', '-no-reboot', '-serial', 'none', '-monitor', 'none',
           '-kernel', args.kernel, '-initrd', args.initrd,
           '-append', f'panic=-1 fsvm.selftest=255 fsvm.format={kind} fsvm.logdisk=1',
           '-drive', f'file={disk},format=raw,if=none,id=d0,cache=unsafe',
           '-device', 'virtio-blk-pci,drive=d0,addr=0x2',
           '-drive', f'file={log},format=raw,if=none,id=d1,cache=unsafe',
           '-device', 'virtio-blk-pci,drive=d1,addr=0x3']
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=args.timeout)
        qemu = f'qemu exit {r.returncode}' + (': ' + r.stdout.decode(errors='replace').strip()[-300:] if r.stdout else '')
    except subprocess.TimeoutExpired:
        qemu = f'qemu still running after {args.timeout} s, stopped'
    with open(log, 'rb') as f:
        lines = f.read().split(b'\0', 1)[0].decode(errors='replace').splitlines()
    selftest = [line for line in lines if line.startswith('fsvm: selftest')]
    missing = [e for e in EXPECTED if not any(line.startswith(e) for line in selftest)]
    print(f'== {name}: {"PASS" if not missing else "FAIL"} ({qemu})')
    for line in selftest:
        print('  ' + line.rstrip())
    for e in missing:
        print('  missing: ' + e)
    return not missing


def main():
    p = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    p.add_argument('--qemu', required=True)
    p.add_argument('--kernel', required=True)
    p.add_argument('--initrd', required=True)
    p.add_argument('--work', required=True, help='a folder for the test disks and logs')
    p.add_argument('--timeout', type=int, default=900, help='seconds per case')
    args = p.parse_args()
    os.makedirs(args.work, exist_ok=True)
    results = [run_case(args, name, kind) for name, kind in CASES]
    print(f'SELFTEST {sum(results)} of {len(results)} passed')
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
