#!/system/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Keeps Magisk root through an OTA. Run as root (su) with Magisk installed.
#
# pocket-magisk-stash ZIP    patch the OTA's boot.img with the installed Magisk and stash it
#                            in /cache/pocket_magisk for ota/pocket_magisk.sh in recovery
# pocket-magisk-stash enable   watch /data/lineageos_updates from a Magisk service.d script
#                              and stash each finished download
# pocket-magisk-stash disable  stop and remove the watcher
# pocket-magisk-stash status   show the stash and the watcher
#
# The stash is boot.img (patched), boot.sha256 (its sha256 and size) and source.sha256 (sha256
# and size of the OTA's boot.img). Recovery writes boot.img only if the boot it just wrote
# matches source.sha256. source.sha256 is written last, so a stash without it is ignored.

MAGISKBIN=/data/adb/magisk
STASH=/cache/pocket_magisk
WORK=/data/local/tmp/pocket_magisk
UPDATES=/data/lineageos_updates
SVC=/data/adb/service.d/pocket_magisk_stash.sh
PIDF=/data/adb/pocket_magisk_stash.pid
LOG=/data/adb/pocket_magisk_stash.log
SELF=/system_ext/bin/pocket-magisk-stash
ERRF=/data/adb/pocket_magisk_stash.err	# last die message, for the failure notification
POLL_S=300	# poll interval when inotifyd is missing or the folder isn't there yet

say() { echo "pocket-magisk-stash: $*"; }
die() { say "$*" >&2; echo "$*" > "$ERRF" 2>/dev/null; exit 1; }

# One fixed tag, so each notification replaces the last. Never stops the stash.
notify() { cmd notification post -t "$1" pocket_magisk_stash "$2" >/dev/null 2>&1 || true; }

need_root() {
  [ "$(id -u)" = 0 ] || die "run this with su"
  for f in magisk magiskboot magiskinit init-ld busybox util_functions.sh boot_patch.sh; do
    [ -f "$MAGISKBIN/$f" ] || die "Magisk is not installed ($MAGISKBIN/$f is missing)"
  done
}

hash_of() { sha256sum "$1" | cut -d' ' -f1; }
size_of() { stat -c %s "$1"; }

# Flags as the Magisk app works them out (app_init in app_functions.sh), then the ones the
# running boot was patched with, from its .backup/.magisk config, where it has them.
get_flags() {
  KEEPVERITY=false
  grep ' / ' /proc/mounts | grep -qv rootfs && KEEPVERITY=true
  LEGACYSAR=false
  grep ' / ' /proc/mounts | grep -q /dev/root && LEGACYSAR=true
  KEEPFORCEENCRYPT=false
  [ "$(getprop ro.crypto.state)" = encrypted ] && KEEPFORCEENCRYPT=true
  grep ' /data ' /proc/mounts | grep -q dm- && KEEPFORCEENCRYPT=true
  PATCHVBMETAFLAG=true
  { [ -e /dev/block/by-name/vbmeta ] || [ -n "$(getprop ro.boot.vbmeta.size)" ] ||
    [ -n "$(getprop ro.boot.vbmeta.device)" ]; } && PATCHVBMETAFLAG=false
  # Not A/B and legacy SAR means no ramdisk in boot, so Magisk goes in recovery.
  RECOVERYMODE=false
  PREINITDEVICE=
  [ -z "$(getprop ro.boot.slot_suffix)" ] && $LEGACYSAR && RECOVERYMODE=true

  local d=$WORK/cur v
  mkdir -p "$d" || return 0
  if (cd "$d" && "$MAGISKBIN/magiskboot" unpack /dev/block/by-name/boot >/dev/null 2>&1 &&
      "$MAGISKBIN/magiskboot" cpio ramdisk.cpio "extract .backup/.magisk config" >/dev/null 2>&1); then
    for k in KEEPVERITY KEEPFORCEENCRYPT RECOVERYMODE; do
      v=$(grep "^$k=" "$d/config" | cut -d= -f2)
      case "$v" in true|false) eval "$k=$v" ;; esac
    done
    v=$(grep '^PREINITDEVICE=' "$d/config" | cut -d= -f2)
    case "$v" in ""|*[!A-Za-z0-9_.-]*) ;; *) PREINITDEVICE=$v ;; esac
  else
    say "the running boot has no Magisk config, using the worked-out flags"
  fi
  rm -rf "$d"
  say "KEEPVERITY=$KEEPVERITY KEEPFORCEENCRYPT=$KEEPFORCEENCRYPT PATCHVBMETAFLAG=$PATCHVBMETAFLAG" \
      "RECOVERYMODE=$RECOVERYMODE LEGACYSAR=$LEGACYSAR PREINITDEVICE=$PREINITDEVICE"
}

stash() {
  local zip=$1 src size out
  need_root
  [ -f "$zip" ] || die "$zip is not a file"
  unzip -p "$zip" META-INF/com/android/metadata 2>/dev/null | grep -qx 'pre-device=titan_pocket' ||
    die "$zip is not a Titan Pocket OTA"

  rm -rf "$STASH" "$WORK"
  mkdir -p "$WORK/bin" || die "can't make $WORK"
  cp -a "$MAGISKBIN/." "$WORK/bin/" || die "can't copy $MAGISKBIN"
  unzip -p "$zip" boot.img > "$WORK/boot.img" && [ -s "$WORK/boot.img" ] ||
    { rm -rf "$WORK"; die "no boot.img in $zip"; }
  src=$(hash_of "$WORK/boot.img")
  size=$(size_of "$WORK/boot.img")
  say "OTA boot.img $src ($size bytes)"

  get_flags
  # boot_patch.sh runs in Magisk's busybox, as the app runs it.
  # An empty PREINITDEVICE is left unset so boot_patch.sh picks one itself.
  [ -n "$PREINITDEVICE" ] && export PREINITDEVICE
  (cd "$WORK/bin" && KEEPVERITY=$KEEPVERITY KEEPFORCEENCRYPT=$KEEPFORCEENCRYPT \
    PATCHVBMETAFLAG=$PATCHVBMETAFLAG RECOVERYMODE=$RECOVERYMODE LEGACYSAR=$LEGACYSAR \
    BOOTMODE=true ASH_STANDALONE=1 ./busybox sh ./boot_patch.sh "$WORK/boot.img") ||
    { rm -rf "$WORK"; die "boot_patch.sh failed"; }
  out=$WORK/bin/new-boot.img
  [ -s "$out" ] || { rm -rf "$WORK"; die "boot_patch.sh made no new-boot.img"; }
  # Check it reads back as Magisk patched. Unpack must return 0, and then cpio test returns 1
  # for a patched ramdisk.
  (cd "$WORK/bin" && ./magiskboot cleanup >/dev/null 2>&1; ./magiskboot unpack "$out" >/dev/null 2>&1) ||
    { rm -rf "$WORK"; die "can't unpack new-boot.img"; }
  (cd "$WORK/bin" && ./magiskboot cpio ramdisk.cpio test >/dev/null 2>&1)
  [ $? = 1 ] || { rm -rf "$WORK"; die "new-boot.img is not Magisk patched"; }

  mkdir -p "$STASH" || { rm -rf "$WORK"; die "can't make $STASH"; }
  cp "$out" "$STASH/boot.img.tmp" && mv "$STASH/boot.img.tmp" "$STASH/boot.img" &&
    [ "$(hash_of "$out")" = "$(hash_of "$STASH/boot.img")" ] &&
    echo "$(hash_of "$out") $(size_of "$STASH/boot.img")" > "$STASH/boot.sha256.tmp" &&
    mv "$STASH/boot.sha256.tmp" "$STASH/boot.sha256" &&
    echo "$(basename "$zip") $(size_of "$zip") $(stat -c %Y "$zip")" > "$STASH/zip" &&
    echo "$src $size" > "$STASH/source.sha256.tmp" &&
    mv "$STASH/source.sha256.tmp" "$STASH/source.sha256" && sync ||
    { rm -rf "$STASH" "$WORK"; die "can't write the stash"; }
  rm -rf "$WORK"
  say "stashed patched boot for $(basename "$zip") in $STASH"
}

# Stash a finished download once. A zip still being written fails unzip, as its central
# directory is at the end, and is tried again on its next close.
stash_download() {
  local f=$1 s t fp now why meta
  case "$f" in *.zip) ;; *) return ;; esac
  [ -f "$f" ] || return
  # Wait for the size to settle.
  s=$(size_of "$f")
  sleep 10
  [ -f "$f" ] && [ "$(size_of "$f")" = "$s" ] || return
  # The Updater keeps the zip after installing it. Skip the running build or an older one and
  # drop its stash. Test builds all share one fingerprint, so the same fingerprint only counts as
  # the running build when the date matches too (or the zip has no date).
  meta=$(unzip -p "$f" META-INF/com/android/metadata 2>/dev/null)
  t=$(echo "$meta" | sed -n 's/^post-timestamp=//p')
  fp=$(echo "$meta" | sed -n 's/^post-build=//p')
  now=$(getprop ro.build.date.utc)
  why=
  case "$t" in
    ""|*[!0-9]*)
      [ -n "$fp" ] && [ "$fp" = "$(getprop ro.build.fingerprint)" ] && why="it is this build ($fp)" ;;
    *)
      case "$now" in ""|*[!0-9]*) now= ;; esac
      if [ -n "$now" ] && [ "$t" -lt "$now" ]; then
        why="it is older than this build ($t < $now)"
      elif [ "$t" = "$now" ] && [ "$fp" = "$(getprop ro.build.fingerprint)" ]; then
        why="it is this build ($fp, $t)"
      fi ;;
  esac
  if [ -n "$why" ]; then
    # Once per zip, so polling doesn't fill the log.
    [ "$LAST_SKIP" = "$f $s" ] || say "$(date) skipping $f: $why"
    LAST_SKIP="$f $s"
    case "$(cat "$STASH/zip" 2>/dev/null)" in "$(basename "$f") "*)
      rm -rf "$STASH" && say "dropped the stash for $(basename "$f")" ;;
    esac
    return
  fi
  [ "$(cat "$STASH/zip" 2>/dev/null)" = "$(basename "$f") $s $(stat -c %Y "$f")" ] &&
    [ -f "$STASH/source.sha256" ] && return
  unzip -l "$f" boot.img >/dev/null 2>&1 || { say "$f is not a whole zip yet"; return; }
  say "$(date) stashing $f"
  notify "Keeping root through the update" "Wait for this to finish before you tap Install"
  rm -f "$ERRF"
  if ( stash "$f" ); then
    notify "Root is ready for the update" "You can tap Install now"
  else
    notify "Root won't be kept" "Installing this update removes root. Patch boot again in Magisk afterwards.$(
      [ -s "$ERRF" ] && echo " ($(cat "$ERRF"))")"
  fi
}

watch() {
  local f
  echo $$ > "$PIDF"
  while [ -f "$SVC" ]; do
    if [ -d "$UPDATES" ]; then
      # Only the newest zip.
      f=$(ls -t "$UPDATES"/*.zip 2>/dev/null | head -n 1)
      [ -n "$f" ] && stash_download "$f"
    fi
    if [ -d "$UPDATES" ] && command -v inotifyd >/dev/null; then
      # w is close after write; in toybox y is moved in. inotifyd runs SELF event once per event.
      inotifyd "$SELF" "$UPDATES:wy" &
      echo "$$ $!" > "$PIDF"
      wait $!
      sleep 60
    else
      sleep $POLL_S
    fi
  done
  rm -f "$PIDF"
}

stop_watch() {
  local p
  [ -f "$PIDF" ] || return 0
  for p in $(cat "$PIDF"); do kill "$p" 2>/dev/null; done
  rm -f "$PIDF"
}

enable() {
  need_root
  mkdir -p "${SVC%/*}" || die "can't make ${SVC%/*}"
  stop_watch
  cat > "$SVC" <<EOF
#!/system/bin/sh
# From pocket-magisk-stash enable: stashes a Magisk patched boot for each finished OTA download.
[ -x $SELF ] && $SELF watch >> $LOG 2>&1 &
EOF
  chmod 0755 "$SVC" || die "can't write $SVC"
  # Start it now too, as service.d only runs at boot.
  nohup "$SELF" watch >> "$LOG" 2>&1 &
  say "enabled, log in $LOG"
}

disable() {
  need_root
  rm -f "$SVC"
  stop_watch
  say "disabled"
}

status() {
  if [ -f "$STASH/source.sha256" ]; then
    echo "stash: $(cat "$STASH/zip" 2>/dev/null)"
    echo "  OTA boot sha256 and size: $(cat "$STASH/source.sha256")"
    echo "  patched boot sha256 and size: $(cat "$STASH/boot.sha256")"
  elif [ -d "$STASH" ]; then
    echo "stash: incomplete, ignored by recovery"
  else
    echo "stash: none"
  fi
  if [ -f "$SVC" ]; then
    if [ -f "$PIDF" ] && kill -0 "$(cut -d' ' -f1 "$PIDF")" 2>/dev/null; then
      echo "watcher: enabled, running"
    else
      echo "watcher: enabled, not running"
    fi
  else
    echo "watcher: disabled"
  fi
}

case "$1" in
  enable) enable ;;
  disable) disable ;;
  status) status ;;
  watch) watch ;;
  -h|--help|"") sed -n '3,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
  *)
    # inotifyd calls SELF EVENTS DIR NAME.
    if [ $# = 3 ] && [ "$2" = "$UPDATES" ]; then
      stash_download "$UPDATES/$3"
    else
      stash "$1"
    fi
    ;;
esac
