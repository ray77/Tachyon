#!/bin/sh
# Release test in FS-UAE (docs/RELEASE.md): two boots, one FS-UAE at a time, no WhatsApp login.
#
#   make release-test
#
#   1. install: boot the release ADF (DF0) with an empty, formatted 20 MiB OFS HDF as DH0, the Workbench 1.3 disk in
#      DF1 and the Extras disk in DF2; the installer answers come from tools/release/test.answers (copied onto the
#      ADF as SYS:install.answers - the release ADF itself stays untouched; choice 4 = FS-UAE); the Aminet a2065.device
#      is offered on a directory drive DH1. The empty HDF has no Workbench, so the installer copies the commands from
#      DF1 (the only case it writes outside DH0:Tachyon). Done when Tachyon/install.log appears on the HDF.
#   2. boot: the HDF alone (no floppy) with a Startup-Sequence the TEST writes (execute DH0:Tachyon/StartTachyon - the
#      installer never writes one). Done when the Startup-Sequence reached its last line (StartTachyon returned) or the timeout ends; then
#      ntp.log (mini_ntp set the clock) and result.txt (client: screen up, stack found, clock seen) are printed; the
#      stack itself prints into the boot window (a redirected log file never appears on OFS while it runs). The client is given SYS:offline.txt, so it stops before the DNS lookup: no
#      WhatsApp server is contacted. SYS:seed.bin is supplied, so the entropy collection (mouse, keys) is skipped too.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
FSUAE=/Applications/FS-UAE.app/Contents/MacOS/fs-uae
XDFTOOL=${XDFTOOL:-$HOME/opt/amitools-venv/bin/xdftool}
WBADF=${WBADF:-$HOME/Documents/FS-UAE/Floppies/wb133-boot.adf}
WBEXTRAS=${WBEXTRAS:-$HOME/Documents/FS-UAE/Floppies/wb133-extras.adf}
A2065DEV=${A2065DEV:-$ROOT/build/a2065dev/a2065.device}
WORK=${TACHYON_RELTEST_WORK:-$ROOT/build/release-test}
ADF="$ROOT/build/release/tachyon-install.adf"
HDF="$WORK/tachyon.hdf"
T_INSTALL=${T_INSTALL:-420}
T_BOOT=${T_BOOT:-420}

[ -f "$ADF" ] || { echo "no $ADF: make release first"; exit 2; }
for f in "$WBADF" "$WBEXTRAS" "$A2065DEV"; do [ -f "$f" ] || { echo "missing: $f"; exit 2; }; done
if pgrep -x fs-uae >/dev/null; then echo "another FS-UAE is running - not starting a second one"; exit 3; fi   # -x: a -f pattern also matched shells whose command text contained it

rm -rf "$WORK"; mkdir -p "$WORK/dh1"
cp "$ADF" "$WORK/install.adf"
"$XDFTOOL" "$WORK/install.adf" write "$HERE/release/test.answers" install.answers >/dev/null
"$XDFTOOL" "$HDF" create size=20Mi + format System ofs >/dev/null   # not "Tachyon": StartTachyon assigns Tachyon:, a volume of that name would win
cp "$A2065DEV" "$WORK/dh1/a2065.device"
trap '' PIPE

run_fsuae() {   # $1 = log name, $2 = timeout, $3 = done check (shell snippet), rest = fs-uae options
  name=$1; tmo=$2; check=$3; shift 3
  "$FSUAE" "$HERE/fsuae/a500-2mb-fast-net.fs-uae" --log_file="$WORK/$name-fs-uae.log" --floppy_drive_speed=0 "$@" >"$WORK/$name-stdout.log" 2>&1 &   # turbo floppies
  PID=$!; i=0
  while [ $i -lt "$tmo" ]; do
    if eval "$check"; then sleep 15; break; fi   # let the OFS handler finish its writes: killed 3 s after the marker, the Tachyon directory had a torn entry
    if ! kill -0 $PID 2>/dev/null; then echo "fs-uae exited early (see $WORK/$name-stdout.log)"; break; fi
    sleep 2; i=$((i+2))
  done
  # wait until fs-uae has really exited before xdftool touches the HDF again: with "sleep 1" the next xdftool write
  # sometimes hit an HDF fs-uae was still closing, and the Amiga then booted a "Volume System is not validated" disk
  # (torn directory blocks, every write refused, the client's result.txt never appeared)
  kill $PID 2>/dev/null || true; wait $PID 2>/dev/null || true; sleep 2
  echo "--- $name: ${i}s"
}

echo "=== 1. install onto the empty HDF"
run_fsuae install "$T_INSTALL" "\"$XDFTOOL\" -r \"$HDF\" list Tachyon 2>/dev/null | grep -q install.log" \
  --floppy_drive_0="$WORK/install.adf" --floppy_drive_1="$WBADF" --floppy_drive_2="$WBEXTRAS" --floppy_drive_count=3 \
  --hard_drive_0="$HDF" --hard_drive_0_priority=-10 --hard_drive_1="$WORK/dh1" --hard_drive_1_label=DH1 --hard_drive_1_priority=-20
"$XDFTOOL" -r "$HDF" type Tachyon/install.log 2>/dev/null || { echo "install.log missing: the installer did not finish"; "$XDFTOOL" -r "$HDF" list | head -40; exit 4; }
echo "--- HDF after the install:"
"$XDFTOOL" -r "$HDF" list | grep -E "^  [A-Za-z]|^    [A-Za-z]|VOLUME|sum:" | head -40
"$XDFTOOL" -r "$HDF" list S/Startup-Sequence >/dev/null 2>&1 && echo "ERROR: the installer wrote S/Startup-Sequence" || echo "ok: no S/Startup-Sequence written by the installer"
echo "--- Tachyon/StartTachyon:"; "$XDFTOOL" -r "$HDF" type Tachyon/StartTachyon
echo "--- Tachyon/S/thewire13.conf:"; "$XDFTOOL" -r "$HDF" type Tachyon/S/thewire13.conf
for f in C/Run C/Wait C/Execute C/Assign L/Disk-Validator System/SetMap Tachyon/Tachyon Tachyon/SetupTachyon Tachyon/C/TheWire13 Tachyon/C/mini_ntp Tachyon/C/WaitReady \
         Tachyon/Libs/bsdsocket.library Tachyon/Libs/utility.library Tachyon/Devs/Networks/a2065fix.device Tachyon/Devs/Networks/a2065.device \
         Tachyon/Devs/Networks/plipbox.device Tachyon/Devs/Keymaps/d Tachyon/S/mini_ntp.conf Tachyon/S/plipbox.config; do
  "$XDFTOOL" -r "$HDF" list "$f" >/dev/null 2>&1 || echo "MISSING on the HDF: $f"
done

echo "=== 2. boot the installed HDF (offline mode: Tachyon:offline.txt, no connection)"
printf 'offline\n' > "$WORK/offline.txt"
"$XDFTOOL" "$HDF" write "$WORK/offline.txt" Tachyon/offline.txt >/dev/null
head -c 64 /dev/urandom > "$WORK/seed.bin"; "$XDFTOOL" "$HDF" write "$WORK/seed.bin" Tachyon/seed.bin >/dev/null   # no user at the mouse in this test
# the user's line, then Avail once StartTachyon returned (what the client and the stack leave)
printf 'execute DH0:Tachyon/StartTachyon\navail >DH0:Tachyon/avail.txt\n' > "$WORK/ss"
"$XDFTOOL" "$HDF" write "$WORK/ss" S/Startup-Sequence >/dev/null
# done when the Startup-Sequence reached its last line (avail.txt: StartTachyon returned, mini_ntp is through) AND the
# client has ended (done) - killing fs-uae while the client still writes leaves torn directory blocks on the HDF
run_fsuae boot "$T_BOOT" "\"$XDFTOOL\" -r \"$HDF\" list Tachyon/avail.txt >/dev/null 2>&1 && \"$XDFTOOL\" -r \"$HDF\" list Tachyon/done >/dev/null 2>&1" \
  --floppy_drive_0= --floppy_drive_count=0 --hard_drive_0="$HDF" --hard_drive_0_priority=6
for f in ntp.log result.txt avail.txt; do echo "--- Tachyon/$f"; "$XDFTOOL" -r "$HDF" type "Tachyon/$f" 2>/dev/null || echo "(none)"; done

echo "=== 3. install again onto the installed HDF (now a disk with a Workbench): nothing outside DH0:Tachyon may change"
printf 'mine\n' > "$WORK/mine.txt"; "$XDFTOOL" "$HDF" write "$WORK/mine.txt" C/MyTool >/dev/null; "$XDFTOOL" "$HDF" write "$WORK/mine.txt" Tachyon/tachyon.creds >/dev/null
"$XDFTOOL" -r "$HDF" read S/Startup-Sequence "$WORK/ss-before" >/dev/null; "$XDFTOOL" -r "$HDF" read Tachyon/StartTachyon "$WORK/conf-before" >/dev/null
"$XDFTOOL" "$HDF" delete Tachyon/install.log >/dev/null
cp "$ADF" "$WORK/reinstall.adf"; "$XDFTOOL" "$WORK/reinstall.adf" write "$HERE/release/test-reinstall.answers" install.answers >/dev/null
run_fsuae reinstall "$T_INSTALL" "\"$XDFTOOL\" -r \"$HDF\" list Tachyon 2>/dev/null | grep -q install.log" \
  --floppy_drive_0="$WORK/reinstall.adf" --floppy_drive_1="$WBADF" --floppy_drive_2="$WBEXTRAS" --floppy_drive_count=3 \
  --hard_drive_0="$HDF" --hard_drive_0_priority=-10 --hard_drive_1="$WORK/dh1" --hard_drive_1_label=DH1 --hard_drive_1_priority=-20
"$XDFTOOL" -r "$HDF" type Tachyon/install.log 2>/dev/null || echo "reinstall: no install.log"
"$XDFTOOL" -r "$HDF" read S/Startup-Sequence "$WORK/ss-after" >/dev/null; "$XDFTOOL" -r "$HDF" read Tachyon/StartTachyon "$WORK/conf-after" >/dev/null
cmp -s "$WORK/ss-before" "$WORK/ss-after" && echo "reinstall: S/Startup-Sequence unchanged" || echo "reinstall: STARTUP-SEQUENCE CHANGED"
cmp -s "$WORK/conf-before" "$WORK/conf-after" && echo "reinstall: StartTachyon identical (same answers)" || echo "reinstall: StartTachyon differs"
[ "$("$XDFTOOL" -r "$HDF" type C/MyTool 2>/dev/null)" = mine ] && echo "reinstall: user file C/MyTool intact" || echo "reinstall: USER FILE DAMAGED"
[ "$("$XDFTOOL" -r "$HDF" type Tachyon/tachyon.creds 2>/dev/null)" = mine ] && echo "reinstall: Tachyon/tachyon.creds intact" || echo "reinstall: CREDS FILE DAMAGED"
echo "=== done: $WORK"
