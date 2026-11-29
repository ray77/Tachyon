#!/bin/sh
# Build the Tachyon release disk: build/release/tachyon-install.adf (docs/RELEASE.md).
#
#   make release          (builds the client, the helpers and the installer first)
#
# On the disk: S/Startup-Sequence (starts the installer), Install (= SetupTachyon after the install), Tachyon/ (what the
# installer copies into DH0:Tachyon:
# the client as Tachyon, TheWire13 + mini_* + sana2hold + WaitReady in C/, bsdsocket.library + our utility.library in Libs/, our
# a2065fix.device and the MIT-licensed OS 1.3 plipbox.device in Devs/Networks/, S/mini_ntp.conf + S/plipbox.config,
# notify.iff when build/notify.iff exists), LICENSES.txt, TheWire13.readme, LIESMICH.txt. Commodore files are never on
# it; the a2065.device (Aminet, no licence) neither - the installer asks for both. TheWire13 is fetched from Aminet when
# build/thewire13/ is missing (needs lha).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
XDFTOOL=${XDFTOOL:-$HOME/opt/amitools-venv/bin/xdftool}
WIRE=${WIRE:-$ROOT/build/thewire13/TheWire13}
OUT=${OUT:-$ROOT/build/release}
ADF="$OUT/tachyon-install.adf"
STAGE="$OUT/adf"
VERSION=$(cd "$ROOT" && git describe --always --dirty 2>/dev/null || echo dev)
DATE=$(date -u +%Y-%m-%d)

if [ ! -f "$WIRE/c/TheWire13" ]; then
  echo "TheWire13 not unpacked under build/thewire13 - fetching comm/tcp/TheWire13.lha from Aminet"
  mkdir -p "$ROOT/build/thewire13"
  curl -fsSL --max-time 120 -o "$ROOT/build/thewire13/TheWire13.lha" http://aminet.net/comm/tcp/TheWire13.lha
  (cd "$ROOT/build/thewire13" && lha xq TheWire13.lha)
fi
for f in "$WIRE/c/TheWire13" "$WIRE/c/mini_ntp" "$WIRE/libs/bsdsocket.library" "$WIRE/devs/networks/plipbox.device" "$WIRE/TheWire13.readme" \
         "$ROOT/build/amiga/wa_probe" "$ROOT/build/amiga/utility.library" "$ROOT/build/amiga/a2065fix.device" "$ROOT/build/amiga/sana2_hold" "$ROOT/build/amiga/install" "$ROOT/build/amiga/waitready"; do
  [ -f "$f" ] || { echo "missing: $f"; exit 2; }
done

rm -rf "$STAGE"; mkdir -p "$STAGE/S" "$STAGE/Tachyon/C" "$STAGE/Tachyon/Libs" "$STAGE/Tachyon/Devs/Networks" "$STAGE/Tachyon/S"
cp "$HERE/release/Startup-Sequence" "$STAGE/S/Startup-Sequence"
cp "$ROOT/build/amiga/install" "$STAGE/Install"
cp "$ROOT/build/amiga/wa_probe" "$STAGE/Tachyon/Tachyon"
cp "$WIRE/c/TheWire13" "$WIRE/c/mini_ntp" "$WIRE/c/mini_ping" "$WIRE/c/mini_nslookup" "$STAGE/Tachyon/C/"
cp "$ROOT/build/amiga/sana2_hold" "$STAGE/Tachyon/C/sana2hold"
cp "$ROOT/build/amiga/waitready" "$STAGE/Tachyon/C/WaitReady"
cp "$WIRE/libs/bsdsocket.library" "$ROOT/build/amiga/utility.library" "$STAGE/Tachyon/Libs/"
cp "$ROOT/build/amiga/a2065fix.device" "$WIRE/devs/networks/plipbox.device" "$STAGE/Tachyon/Devs/Networks/"
cp "$HERE/release/mini_ntp.conf" "$HERE/release/plipbox.config" "$STAGE/Tachyon/S/"
[ -f "$ROOT/build/notify.iff" ] && cp "$ROOT/build/notify.iff" "$STAGE/Tachyon/notify.iff"
cp "$WIRE/TheWire13.readme" "$STAGE/TheWire13.readme"
sed "s/@VERSION@/$VERSION/; s/@DATE@/$DATE/" "$HERE/release/LICENSES.txt" > "$STAGE/LICENSES.txt"
sed "s/@VERSION@/$VERSION/; s/@DATE@/$DATE/" "$HERE/release/LIESMICH.txt" > "$STAGE/LIESMICH.txt"
# per-user files must never be on the disk (the staging dir is built from scratch, this is the guard)
for f in tachyon.creds tachyon.prekeys tachyon.sessions tachyon.next tachyon.chats tachyon.msgs seed.bin now.txt chat.txt; do
  [ -e "$STAGE/Tachyon/$f" ] && { echo "refusing: $f on the release disk"; exit 3; }
done

rm -f "$ADF"
"$XDFTOOL" "$ADF" create + format TachyonInstall + boot install + write "$STAGE/S" S + write "$STAGE/Install" Install \
  + write "$STAGE/Tachyon" Tachyon + write "$STAGE/LICENSES.txt" LICENSES.txt + write "$STAGE/TheWire13.readme" TheWire13.readme \
  + write "$STAGE/LIESMICH.txt" LIESMICH.txt >/dev/null
"$XDFTOOL" "$ADF" list | tail -3
echo "release disk: $ADF ($VERSION)"
