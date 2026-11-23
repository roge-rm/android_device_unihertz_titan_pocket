#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Puts Magisk back on boot at the end of an OTA, from the stash pocket-magisk-stash made on the
# phone before it rebooted to recovery (magisk/pocket_magisk_stash.sh). releasetools.py runs it
# after the boot write and the second backuptool restore. It never fails the OTA: it always
# exits 0 and logs to stdout, which goes to recovery.log.
#
# The stash is /cache/pocket_magisk with boot.img (Magisk patched), boot.sha256 and
# source.sha256 ("sha256 size" each). If the first size bytes of the boot partition hash to
# source.sha256, the boot this OTA wrote is the one the stash was patched from, so boot.img
# is written over it and read back. The stash is removed in every case.
#
# Host tests only: POCKET_MAGISK_CACHE is the cache directory (not mounted) and
# POCKET_MAGISK_BOOT the boot device or image file, and there's no sync.

CACHE=${POCKET_MAGISK_CACHE:-/cache}
BOOT=${POCKET_MAGISK_BOOT:-/dev/block/by-name/boot}
CACHE_DEV=/dev/block/by-name/cache
S=$CACHE/pocket_magisk
MOUNTED=

say() { echo "pocket_magisk: $*"; }

finish() {
  rm -rf "$S"
  [ -n "$POCKET_MAGISK_CACHE" ] || sync
  [ -n "$MOUNTED" ] && umount "$CACHE"
  exit 0
}

# sha256 of the first SIZE bytes of FILE.
head_hash() { head -c "$2" "$1" | sha256sum | cut -d' ' -f1; }

# Write IMAGE to the boot device and zero the rest of it, as Magisk's flash_image does.
write_boot() {
  [ -b "$BOOT" ] && blockdev --setrw "$BOOT"
  { cat "$1"; head -c $((psize - $(stat -c %s "$1"))) /dev/zero; } > "$BOOT" || return 1
  [ -n "$POCKET_MAGISK_CACHE" ] || sync
}

part_size() {
  if [ -b "$1" ]; then blockdev --getsize64 "$1"; else stat -c %s "$1"; fi
}

if [ -z "$POCKET_MAGISK_CACHE" ] && ! grep -q " $CACHE " /proc/mounts; then
  mount -t ext4 "$CACHE_DEV" "$CACHE" || { say "cannot mount $CACHE, boot left as written"; exit 0; }
  MOUNTED=1
fi

if [ ! -d "$S" ]; then
  say "no stash, boot left as written"
  finish
fi
if [ ! -f "$S/source.sha256" ] || [ ! -f "$S/boot.sha256" ] || [ ! -f "$S/boot.img" ]; then
  say "stash is incomplete, boot left as written"
  finish
fi

read -r src src_size < "$S/source.sha256"
read -r new new_size < "$S/boot.sha256"
psize=$(part_size "$BOOT")
for n in "$src_size" "$new_size" "$psize"; do
  case "$n" in
    *[!0-9]*|"") say "stash or boot sizes are not numbers, boot left as written"; finish ;;
  esac
done
if [ "$(stat -c %s "$S/boot.img")" != "$new_size" ] ||
    [ "$(head_hash "$S/boot.img" "$new_size")" != "$new" ]; then
  say "stashed boot.img does not match boot.sha256, boot left as written"
  finish
fi
if [ "$new_size" -gt "$psize" ] || [ "$src_size" -gt "$psize" ]; then
  say "stash is larger than boot ($psize bytes), boot left as written"
  finish
fi
cur=$(head_hash "$BOOT" "$src_size")
if [ "$cur" != "$src" ]; then
  say "boot is not the one the stash was patched from ($cur, stash $src), boot left as written"
  finish
fi

# Keep the OTA's boot in RAM to put back if the read back fails.
KEEP=${POCKET_MAGISK_KEEP:-/tmp/pocket_magisk_boot.img}
if ! head -c "$src_size" "$BOOT" > "$KEEP" || [ "$(head_hash "$KEEP" "$src_size")" != "$src" ]; then
  rm -f "$KEEP"
  say "cannot keep a copy of boot, boot left as written"
  finish
fi
say "writing the Magisk patched boot"
write_boot "$S/boot.img" || say "boot write failed"
if [ "$(head_hash "$BOOT" "$new_size")" = "$new" ]; then
  say "boot is Magisk patched ($new)"
else
  say "read back does not match, writing the OTA's boot again"
  write_boot "$KEEP"
  if [ "$(head_hash "$BOOT" "$src_size")" = "$src" ]; then
    say "boot is the OTA's again, without Magisk"
  else
    say "boot does not match the OTA's either, flash boot.img from the OTA before rebooting"
  fi
fi
rm -f "$KEEP"
finish
