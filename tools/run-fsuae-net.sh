#!/bin/sh
# Run the Amiga WhatsApp probe (or any program needing TCP/IP) inside FS-UAE on the Tachyon reference
# machine with network: A500, Kickstart 1.3, 512 KiB Chip + 1 MiB Fast, NET_FAST=2048 for 2 MiB, emulated A2065 Ethernet on
# FS-UAE's slirp NAT (tools/fsuae/a500-1mb-fast-net.fs-uae), TheWire13 as the TCP/IP stack.
#
#   tools/run-fsuae-net.sh <amiga-executable> [timeout-seconds]
#
# DH0 is assembled from: the WB 1.3 disk's Run/Wait commands (extracted with amitools' xdftool from the
# user's own ADF), TheWire13's C:/LIBS: files, the Aminet a2065.device in DEVS:Networks (both unpacked
# under build/ by hand, see docs/NETWORK.md), a generated S:thewire13.conf for slirp and a Startup-Sequence
# that starts the stack in the background, waits, runs the program and ends the CLI. Inputs for the probe:
# SYS:seed.bin (64 bytes from /dev/urandom; the installed client keeps its own, docs/RNG.md), SYS:now.txt (UTC time;
# installed: mini_ntp), SYS:waip.txt (dig), SYS:gap.txt (GAP), SYS:probe.txt when PAIR=0 (the binary defaults to the chat client).
# The program must create SYS:result.txt and finally SYS:done. The stack's console output lands in
# SYS:stack.log.
set -eu
EXE=${1:?usage: run-fsuae-net.sh <executable> [timeout]}
TIMEOUT=${2:-600}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
FSUAE=/Applications/FS-UAE.app/Contents/MacOS/fs-uae
XDFTOOL=${XDFTOOL:-$HOME/opt/amitools-venv/bin/xdftool}
WBADF=${WBADF:-$HOME/Documents/FS-UAE/Floppies/wb133-boot.adf}
WBEXTRAS=${WBEXTRAS:-$HOME/Documents/FS-UAE/Floppies/wb133-extras.adf}   # Devs/Keymaps lives on the Extras disk
KEYMAP=${KEYMAP:-d}            # SetMap before the probe: d = German (FS-UAE sends the host's key positions, the ROM keymap is usa0); "" = none
WIRE=${WIRE:-$ROOT/build/thewire13/TheWire13}
A2065DEV=${A2065DEV:-$ROOT/build/a2065dev/a2065.device}
WORK=${TACHYON_NET_WORK:-"$ROOT/build/fsuae-net"}
DH0="$WORK/dh0"
NET_DHCP=${NET_DHCP:-0}
NET_FAST=${NET_FAST:-1024}    # Fast RAM in KiB: 1024 = benchmark machine, 2048 = the client's minimum (docs/NETWORK.md 6)
NET_CONF=${NET_CONF:-a500-1mb-fast-net.fs-uae}   # machine: the A500 (Kickstart 1.3, Fast RAM per NET_FAST) or a1200-net.fs-uae
                               # (standard A1200: 68020, Kickstart 3.1, 2 MiB Chip, no Fast RAM: NET_FAST=0)
NET_RXBUF=${NET_RXBUF:-8192}   # socket_rx_buffer and tcp_window: TheWire13's TCP pool is max_tcp (12) x this; the default 40000 costs
                               # 480 KiB, 16 KiB left 12 KB of Fast RAM free in live chat attempt 5 (8 KiB: ~115 KB). The inbound rate is
                               # bounded by the 68000's TLS decryption (~3 KB/s), not by the window (docs/SIGNAL.md 6)
NET_LOG=${NET_LOG:-0}          # log_enabled in thewire13.conf
NET_WAIT=${NET_WAIT:-8}        # seconds between starting the stack and the program
NET_STACK=${NET_STACK:-50000}  # CLI stack for the stack task (Kickstart 1.3 default is 4000 bytes)
GAP=${GAP:-0}

for f in "$WIRE/c/TheWire13" "$WIRE/libs/bsdsocket.library" "$A2065DEV" "$WBADF"; do
  [ -f "$f" ] || { echo "missing: $f (see docs/NETWORK.md for the downloads)"; exit 2; }
done

rm -rf "$WORK"; mkdir -p "$DH0/S" "$DH0/C" "$DH0/Libs" "$DH0/Devs/Networks"
cp "$EXE" "$DH0/test"
# C: commands from the user's Workbench 1.3 disk (Kickstart 1.3 has none in ROM)
for c in Run Wait Stack Echo ChangeTaskPri Avail Assign; do "$XDFTOOL" "$WBADF" read "c/$c" "$DH0/C/$c" >/dev/null; done
# keyboard layout: System/SetMap (boot disk) + Devs/Keymaps/<KEYMAP> (Extras disk); without them the GUI sees the US layout
SETMAP_LINE=""
if [ -n "$KEYMAP" ]; then
  if [ -f "$WBEXTRAS" ]; then
    mkdir -p "$DH0/Devs/Keymaps"
    "$XDFTOOL" "$WBADF" read system/SetMap "$DH0/C/SetMap" >/dev/null && "$XDFTOOL" "$WBEXTRAS" read "devs/keymaps/$KEYMAP" "$DH0/Devs/Keymaps/$KEYMAP" >/dev/null \
      && SETMAP_LINE="setmap $KEYMAP\n" || echo "(keymap $KEYMAP not installed: SetMap or Devs/Keymaps/$KEYMAP missing on the disks)"
  else echo "(no Extras disk at $WBEXTRAS: US keymap; set WBEXTRAS or KEYMAP=)"; fi
fi
cp "$WIRE/c/TheWire13" "$WIRE/c/mini_ping" "$WIRE/c/mini_ntp" "$WIRE/c/mini_nslookup" "$DH0/C/" 2>/dev/null || cp "$WIRE/c/TheWire13" "$DH0/C/"
cp "$WIRE/libs/bsdsocket.library" "$DH0/Libs/"
# utility.library V37 for 1.3 (make utility13): the a2065.device opens it at init time
[ -f "$ROOT/build/amiga/utility.library" ] && cp "$ROOT/build/amiga/utility.library" "$DH0/Libs/"
[ -f "$ROOT/build/amiga/sana2_hold" ] && cp "$ROOT/build/amiga/sana2_hold" "$DH0/C/sana2hold"
NET_HOLD=${NET_HOLD:-0}        # 1: configure the interface with its ROM address first and keep it open (sana2hold)
HOLD_LINE=""; [ "$NET_HOLD" = 1 ] && HOLD_LINE='run >NIL: C:sana2hold\nwait 3\n'
cp "$A2065DEV" "$DH0/Devs/Networks/a2065.device"
# a2065fix.device (make sanafix) wraps the driver for TheWire13's S2_CONFIGINTERFACE; NET_FIX=0 talks to a2065.device directly
NET_FIX=${NET_FIX:-1}
SANADEV=devs:networks/a2065.device
if [ "$NET_FIX" = 1 ] && [ -f "$ROOT/build/amiga/a2065fix.device" ]; then cp "$ROOT/build/amiga/a2065fix.device" "$DH0/Devs/Networks/"; SANADEV=devs:networks/a2065fix.device; fi
# slirp: guest 10.0.2.15/24, gateway 10.0.2.2, DNS 10.0.2.3. With NET_DHCP=1 the same addresses must come from slirp's DHCP
# server; TheWire13 falls back to the static entries when DHCP fails (readme 1.6), so the static fallback is then an
# unroutable address and a failed DHCP shows up as "IP: 192.168.77.5 (static)" in SYS:stack.log and a connect timeout.
if [ "$NET_DHCP" = 1 ]; then S_IP=192.168.77.5; S_GW=192.168.77.1; S_DNS=192.168.77.1; else S_IP=10.0.2.15; S_GW=10.0.2.2; S_DNS=10.0.2.3; fi
cat > "$DH0/S/thewire13.conf" <<EOF
device=$SANADEV
unit=0

dhcp=$NET_DHCP

ip=$S_IP
netmask=255.255.255.0
gateway=$S_GW

dns=$S_DNS
dns2=$S_DNS

hostname=tachyon
domain=lan
mtu=1500

socket_rx_buffer=$NET_RXBUF
tcp_window=$NET_RXBUF

log_enabled=$NET_LOG
EOF
head -c 64 /dev/urandom > "$DH0/seed.bin"
date -u +%Y%m%d%H%M%SZ | tr -d '\n' > "$DH0/now.txt"
dig +short web.whatsapp.com 2>/dev/null | grep -E '^[0-9.]+$' | head -1 | tr -d '\n' > "$DH0/waip.txt" || true
printf '%s' "$GAP" > "$DH0/gap.txt"
# fingerprint of WhatsApp's verified intermediate Noise certificate (32 bytes, written by make wa-probe or an earlier
# Amiga run): with it the probe skips the ~11 s XEdDSA verification of the intermediate; copied back after the run
NCACHE=${NOISE_CACHE:-$ROOT/build/wa_noise_cache.bin}
[ -f "$NCACHE" ] && cp "$NCACHE" "$DH0/noisecache.bin"
# TLS certificate cache (leaf fingerprint + prepared RSA key, x509_cache_write): skips the RSA chain verification
TCACHE=${TLS_CACHE_FILE:-$ROOT/build/wa_tls_cache.bin}
[ -f "$TCACHE" ] && cp "$TCACHE" "$DH0/tlscache.bin"
# notification sound (IFF 8SVX, the GUI plays it on incoming texts; absent = silent)
NOTIFY=${NOTIFY:-$ROOT/build/notify.iff}
[ -f "$NOTIFY" ] && cp "$NOTIFY" "$DH0/notify.iff"
# pairing / login mode (make run-pair, docs/PROTOCOL.md 11): SYS:pair.txt switches the probe to it; the credentials record
# travels in both directions so a paired Amiga logs in on the next run (PAIR_CREDS, default build/tachyon-a500.creds)
PAIR=${PAIR:-0}
PAIR_CREDS=${PAIR_CREDS:-$ROOT/build/tachyon-a500.creds}
PAIR_PREKEYS=${PAIR_PREKEYS:-$ROOT/build/tachyon-a500.prekeys}      # the one-time prekey batch travels the same way
PAIR_NEXT=${PAIR_NEXT:-$ROOT/build/tachyon-a500.next}               # key material for the next connection (single use: the
                                                                     # Amiga deletes it before use; a missing file after the run deletes ours)
rm -f "$DH0/tachyon.next"
PAIR_SESSIONS=${PAIR_SESSIONS:-$ROOT/build/tachyon-a500.sessions}       # Signal sessions (docs/SIGNAL.md), copied both ways
STORE_CHATS=${STORE_CHATS:-$ROOT/build/tachyon-a500.chats}              # the local history (docs/STORE.md): chats + message log, copied both ways
STORE_MSGS=${STORE_MSGS:-$ROOT/build/tachyon-a500.msgs}                 # (live run 21: rm -rf "$WORK" above had erased them at every start)
# the client is the default mode of the binary; PAIR=0 asks for the bare connection probe with SYS:probe.txt
if [ "$PAIR" != 1 ]; then printf 'probe\n' > "$DH0/probe.txt"; fi
if [ "$PAIR" = 1 ]; then [ -f "$PAIR_CREDS" ] && cp "$PAIR_CREDS" "$DH0/tachyon.creds"; [ -f "$PAIR_PREKEYS" ] && cp "$PAIR_PREKEYS" "$DH0/tachyon.prekeys"; [ -f "$PAIR_NEXT" ] && cp "$PAIR_NEXT" "$DH0/tachyon.next"; [ -f "$PAIR_SESSIONS" ] && cp "$PAIR_SESSIONS" "$DH0/tachyon.sessions"; fi
[ -f "$STORE_CHATS" ] && cp "$STORE_CHATS" "$DH0/tachyon.chats"; [ -f "$STORE_MSGS" ] && cp "$STORE_MSGS" "$DH0/tachyon.msgs"
# the interim chat (make run-chat): CHAT_TO = the peer's number (digits, device 0 = the phone), CHAT_SEND = one text sent
# after <active/>, CHAT_LINGER = seconds online; lines typed in the emulated console window are sent too
if [ -n "${CHAT_TO:-}" ]; then printf '%s\n%s\n%s\n' "$CHAT_TO" "${CHAT_SEND:-}" "${CHAT_LINGER:-180}" > "$DH0/chat.txt"; fi
# the redirection after the command name belongs to the started program (its banner, DHCP and SANA messages),
# the one after Run only to Run's own "[CLI 2]" line
# Order: the program first (it waits up to 60 s for the stack), then TheWire13, which sizes its TCP PCB pool
# (12 x 40 KiB by default, no config key) from the memory that is left: with the stack first, Fast RAM is gone
# (Avail: 464 bytes) and a 400 KiB program cannot load. NET_ORDER=stack-first restores the old order.
NET_ORDER=${NET_ORDER:-probe-first}
if [ "${NET_NOSTACK:-0}" = 1 ]; then printf 'stack %s\nassign Tachyon: SYS:\ntest\n' "$NET_STACK" > "$DH0/S/Startup-Sequence"   # driver tests without the stack
elif [ "$NET_ORDER" = probe-first ]; then
  printf "stack %s\nassign Tachyon: SYS:\n${SETMAP_LINE}echo \"Tachyon: Probe startet (eigenes Fenster), danach der TCP/IP-Stack TheWire13 - bitte warten\"\n${HOLD_LINE}run >NIL: test\nwait 2\nrun >NIL: C:TheWire13 >SYS:stack.log\nwait %s\navail >SYS:avail.txt\n" "$NET_STACK" "$NET_WAIT" > "$DH0/S/Startup-Sequence"
else printf "stack %s\nassign Tachyon: SYS:\n${SETMAP_LINE}echo \"Tachyon: TCP/IP-Stack TheWire13 startet, die Probe folgt in %s s - bitte warten\"\n${HOLD_LINE}run >NIL: C:TheWire13 >SYS:stack.log\nwait %s\navail >SYS:avail.txt\ntest\navail >SYS:avail2.txt\n" "$NET_STACK" "$NET_WAIT" "$NET_WAIT" > "$DH0/S/Startup-Sequence"; fi

# SIGPIPE ignored, inherited by fs-uae across exec: three live runs ended with fs-uae killed hard on a transmit right
# after a long inbound stall (log cut mid-line, no crash report) - the pattern of slirp writing to a host socket the
# server had already closed; ignored, send() returns EPIPE and the emulator lives on
trap '' PIPE
"$FSUAE" "$HERE/fsuae/$NET_CONF" \
    --floppy_drive_0= \
    --hard_drive_0="$DH0" --hard_drive_0_label=DH0 --hard_drive_0_priority=6 \
    --fast_memory="$NET_FAST" --log_file="$WORK/fs-uae.log" >"$WORK/stdout.log" 2>&1 &
PID=$!
i=0
while [ $i -lt "$TIMEOUT" ]; do
  if [ -f "$DH0/done" ]; then sleep 1; break; fi
  if ! kill -0 $PID 2>/dev/null; then echo "fs-uae exited early (see $WORK/stdout.log)"; break; fi
  sleep 1; i=$((i+1))
done
kill $PID 2>/dev/null || true
[ -f "$DH0/sana2hold.log" ] && { echo "--- SYS:sana2hold.log ---"; cat "$DH0/sana2hold.log"; }
[ -f "$DH0/avail.txt" ] && { echo "--- SYS:avail.txt (after both started) ---"; cat "$DH0/avail.txt"; }
echo "--- SYS:stack.log ---"
cat "$DH0/stack.log" 2>/dev/null || echo "(no stack.log)"
[ -f "$DH0/amitcp13.log" ] && { echo "--- SYS:amitcp13.log (NET_LOG=1) ---"; cat "$DH0/amitcp13.log"; }
echo "--- SYS:result.txt after ${i}s ---"
cat "$DH0/result.txt" 2>/dev/null || echo "(no result.txt)"
if [ -f "$DH0/noisecache.bin" ] && [ -f "$DH0/done" ]; then cp "$DH0/noisecache.bin" "$NCACHE" && echo "(noise certificate cache saved to $NCACHE)"; fi
if [ -f "$DH0/tlscache.bin" ] && [ -f "$DH0/done" ]; then cp "$DH0/tlscache.bin" "$TCACHE" && echo "(tls certificate cache saved to $TCACHE)"; fi
if [ "$PAIR" = 1 ] && [ -f "$DH0/tachyon.creds" ]; then cp "$DH0/tachyon.creds" "$PAIR_CREDS" && echo "(credentials saved to $PAIR_CREDS)"; fi
if [ "$PAIR" = 1 ] && [ -f "$DH0/tachyon.prekeys" ]; then cp "$DH0/tachyon.prekeys" "$PAIR_PREKEYS" && echo "(prekeys saved to $PAIR_PREKEYS)"; fi
if [ "$PAIR" = 1 ] && [ -f "$DH0/tachyon.sessions" ]; then cp "$DH0/tachyon.sessions" "$PAIR_SESSIONS" && echo "(signal sessions saved to $PAIR_SESSIONS)"; fi
if [ -f "$DH0/tachyon.chats" ]; then cp "$DH0/tachyon.chats" "$STORE_CHATS"; [ -f "$DH0/tachyon.msgs" ] && cp "$DH0/tachyon.msgs" "$STORE_MSGS"; echo "(local history saved to $STORE_CHATS / $STORE_MSGS)"; fi
if [ "$PAIR" = 1 ]; then
  if [ -f "$DH0/tachyon.next" ] && [ -f "$DH0/done" ]; then cp "$DH0/tachyon.next" "$PAIR_NEXT" && echo "(next connection's keys saved to $PAIR_NEXT)";
  else rm -f "$PAIR_NEXT"; fi
fi
