# fsvm: SD cards and USB drives mounted in a protected VM

Android's kernel parses neither the partition table nor the filesystem of an SD card or USB drive, nor an app's OBB
image. A small protected VM with its own Linux kernel reads them, and `fsvmd` serves the files to Android through FUSE
after checking everything the VM sends.

```
card -> fsvmd --probe: the VM reads the partition table, fsvmd checks it (proto/src/layout.rs), vold makes volumes
card -> vold (sets up a device-mapper range per partition, mounts FUSE)
     -> fsvmd (its slot's own user, no capabilities, SELinux domain fsvmd)
     -> protected VM: the guest kernel parses FAT or exFAT and checks and repairs it, fsvm_guest_init serves files over vsock
     -> fsvmd checks every reply (fsvm_proto) -> FUSE at /mnt/media_rw/<uuid> -> MediaProvider's FUSE as before
```

## Layout

- `proto/`: the protocol and the checking client (`libfsvm_proto`), with unit tests and tests against a hostile
  server (`cargo test` on any machine, `fsvm_proto_test` and `fsvm_proto_hostile_test` in the tree).
- `fsvmd/`: the daemon that serves the public partitions of a card or USB drive, all from one VM per drive (each
  partition a disk of that VM and a range of its own), and OBB images. vold asks init's fsvmd service (`fsvmd_launcher`,
  or `fsvmd_obb_launcher` for an OBB slot, `fsvmd.rc`, `launcher.rs`, each a domain of its own) to start one, as the
  slot's own user without capabilities. Before
  every orderly stop fsvmd has the VM write the volume back and unmount it, so an eject loses nothing.
- `guest/`: the VM's `/init` (`fsvm_guest_init`, static), its partition table reader (`table.c`, host-tested by
  `fsvm_guest_table_test` on hostile tables) and its initramfs (`fsvm_guest_initrd`). `fsvm_guest_initrd_selftest`
  is the same with a self test (`guest/selftest.c`), in no image. `guest/selftest_harness.py` boots it with the guest
  kernel under the tree's QEMU (`prebuilts/android-emulator/trusty-x86_64/bin/qemu-system-aarch64`) on disks the VM
  formats as FAT32 and exFAT. `hosttests.sh` (in a tree set up with lunch) builds and runs every host test and the
  harness.
- `fuzz/` and `fsvmctl/`: the fuzz targets with their corpora, and a test client for the VM.
- `Android.bp`.

The guest kernel and its signing live in `packages/modules/Virtualization` (`guest/diamaneos`), so that release
signing signs the kernel again with the key pvmfw trusts. vold's side is `fs/Fsvm.cpp` in `system/vold`.

## Rules

- **Fail closed:** if the VM does not serve the volume, the volume is not mounted. No code path mounts FAT or exFAT
  in Android's kernel on a build with `diamaneos.fs_in_vm`. No setting turns it off.
- **Nothing unchecked:** names must pass `proto/src/names.rs`, sizes, times, counts and lengths are bounded, every
  call has a total deadline, and owner, group and mode come from vold, never from the card. A malformed reply ends
  the session, and a new VM takes over, at most 3 within 10 minutes. After that the volume is not served until it is
  mounted again.
- **The VM keeps no state:** a fresh instance disk in memory each start.
- **No partition table in Android's kernel:** the kernel reads none of an SD card or USB disk
  (`CONFIG_BLK_NO_EXTERNAL_PART_SCAN`). vold sets up a device-mapper range of exactly the partition the VM read and
  fsvmd checked, for each public partition, a format and adoptable storage.
- **Only an SD card is formatted or repaired:** formatting, partitioning and a repair run only on an SD card in the
  phone's slot. The kernel drops an SD card's disk when the card comes out, so a write meant for one card cannot reach
  the next.
- **A USB drive is never formatted or repaired:** a USB card reader may keep its disk for another card of the same
  size. A sound USB drive is served, read and written. One that needs a repair stays read-only.
- **A card the VM cannot open is not "corrupted":** vold reports it as `VOLUME_STATE_UNOPENABLE` and SystemUI shows a
  plain notice without a format offer.
