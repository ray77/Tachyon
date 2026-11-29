# WhatsA500 - build on macOS/Linux, run on an emulated A500 (see docs/TOOLCHAIN.md)
#
#   make host-test      portable X25519 reference + RFC/Go vectors on the host
#   make amiga          build/amiga/x25519bench (Kickstart 1.3 hunk executable)
#   make run            run the benchmark in FS-UAE and print SYS:result.txt
#   make vectors        regenerate tests/vectors/x25519_random.txt with Go
#
VBCC    ?= $(HOME)/opt/vbcc
NDK     ?= $(HOME)/opt/ndk32
VC      := $(VBCC)/bin/vbccm68k
VASM    ?= vasmm68k_mot
HOSTCC  ?= cc

# -O=1023 is vc's -O2; -speed trades size for speed; 68000 only, no FPU.
# FE16_ASM: fe16_mul/fe16_sqr come from crypto/m68k/fe16.s (included by startup.s)
VCFLAGS := -quiet -O=1023 -speed -cpu=68000 -c99 -no-cpp-warn -DFE16_ASM \
           -I$(VBCC)/targets/m68k-kick13/include -I$(NDK)/Include_H -Icrypto/ref
VASMFLAGS := -quiet -Fhunkexe -kick1hunks -nowarn=62 -m68000

HOST_CFLAGS := -O2 -Wall -Wextra -std=c99 -Icrypto/ref

CRYPTO_SRC := crypto/ref/x25519_ref.c crypto/ref/sha512.c crypto/ref/ed25519.c crypto/ref/sha256.c crypto/ref/aes.c crypto/ref/drbg.c crypto/ref/noise.c crypto/ref/rsa.c crypto/ref/x509.c crypto/ref/tls12.c crypto/ref/tls13.c crypto/ref/sha1.c crypto/ref/ws.c crypto/ref/heartbeat.c crypto/ref/yield.c
BENCH_SRC  := bench/x25519_bench.c
# no linker available on macOS: one unity translation unit -> one .s -> vasm -Fhunkexe
UNITY_SRC  := bench/amiga/unity.c
AMIGA_ASM  := build/amiga/x25519bench.s

.PHONY: all host-test amiga run vamos vectors clean tls-test tls13-test ws-test heartbeat-test wa-probe wa-pair wa-probe-tunnel wa-capture run-pair run-chat wabinary-test wabinary-vectors run-blitaes run-blitgcm amiga-probe run-probe vamos-probe utility13 utility13-test sana2-probe run-sana2 sanafix amiga-screen run-screen amiga-gui run-gui gui-test gui-png

all: host-test amiga

# ---- host ------------------------------------------------------------------
build/x25519_test: tests/x25519_test.c $(CRYPTO_SRC) crypto/ref/x25519.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/x25519_test.c $(CRYPTO_SRC) -o $@

build/ed25519_test: tests/ed25519_test.c $(CRYPTO_SRC) crypto/ref/x25519.h crypto/ref/ed25519.h crypto/ref/sha512.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/ed25519_test.c $(CRYPTO_SRC) -o $@

build/sha256_test: tests/sha256_test.c crypto/ref/sha256.c crypto/ref/sha256.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/sha256_test.c crypto/ref/sha256.c -o $@

build/noise_test: tests/noise_test.c $(CRYPTO_SRC) crypto/ref/noise.h bench/xeddsa_vector.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/noise_test.c $(CRYPTO_SRC) -o $@

build/rsa_test: tests/rsa_test.c crypto/ref/rsa.c crypto/ref/rsa.h crypto/ref/sha256.c crypto/ref/yield.c
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/rsa_test.c crypto/ref/rsa.c crypto/ref/sha256.c crypto/ref/yield.c -o $@

build/x509_test: tests/x509_test.c crypto/ref/x509.c crypto/ref/x509.h crypto/ref/rsa.c crypto/ref/sha256.c tests/certs/wa_rsa_chain.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/x509_test.c crypto/ref/x509.c crypto/ref/rsa.c crypto/ref/sha256.c crypto/ref/yield.c -o $@

build/tls_test: tests/tls_test.c $(CRYPTO_SRC) crypto/ref/tls12.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/tls_test.c $(CRYPTO_SRC) -o $@

# TLS 1.2 RSA client against a loopback Go server (tools/tlsserver), one connection
tls-test: build/tls_test
	@mkdir -p build
	go run ./tools/tlsserver -listen 127.0.0.1:4433 -cert build/tls_test_cert.der -n 1 > build/tlsserver.log 2>&1 & \
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do grep -q READY build/tlsserver.log 2>/dev/null && break; sleep 0.5; done; \
	./build/tls_test build/tls_test_cert.der 4433 tests/vectors/tls_session.bin; r=$$?; sleep 0.5; cat build/tlsserver.log; exit $$r

build/tls13_test: tests/tls13_test.c $(CRYPTO_SRC) crypto/ref/tls13.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/tls13_test.c $(CRYPTO_SRC) -o $@

# TLS 1.3 client (X25519, AES-128-GCM, RSA-PSS) against a loopback Go server (tools/tls13server), six connections;
# the first is recorded to tests/vectors/tls13_session.bin for the Amiga replay (bench/tls13_vector.h)
tls13-test: build/tls13_test
	@mkdir -p build
	go run ./tools/tls13server -listen 127.0.0.1:4436 -cert build/tls13_test_cert.der -n 6 > build/tls13server.log 2>&1 & \
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do grep -q READY build/tls13server.log 2>/dev/null && break; sleep 0.5; done; \
	./build/tls13_test build/tls13_test_cert.der 4436 tests/vectors/tls13_session.bin; r=$$?; sleep 0.5; cat build/tls13server.log; exit $$r

build/ws_test: tests/ws_test.c crypto/ref/ws.c crypto/ref/ws.h crypto/ref/sha1.c crypto/ref/drbg.c crypto/ref/sha256.c
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/ws_test.c crypto/ref/ws.c crypto/ref/sha1.c crypto/ref/drbg.c crypto/ref/sha256.c -o $@

# WebSocket client against a loopback coder/websocket echo server
ws-test: build/ws_test
	go run ./tools/wsserver -listen 127.0.0.1:4434 > build/wsserver.log 2>&1 & \
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do grep -q READY build/wsserver.log 2>/dev/null && break; sleep 0.5; done; \
	./build/ws_test 4434; r=$$?; sleep 0.5; cat build/wsserver.log; exit $$r

# heartbeat (pong frames from the crypto progress hook) against the loopback echo server, which counts pongs
build/heartbeat_test: tests/heartbeat_test.c $(CRYPTO_SRC) crypto/ref/heartbeat.h crypto/ref/ws.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/heartbeat_test.c $(CRYPTO_SRC) -o $@

heartbeat-test: build/heartbeat_test
	go run ./tools/wsserver -listen 127.0.0.1:4435 > build/wsserver_hb.log 2>&1 & \
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do grep -q READY build/wsserver_hb.log 2>/dev/null && break; sleep 0.5; done; \
	./build/heartbeat_test 4435; r=$$?; sleep 0.5; cat build/wsserver_hb.log; exit $$r

# our own TLS 1.3 + WebSocket + Noise XX client against web.whatsapp.com with 30 s of simulated A500
# computing time and the pong heartbeat (network, manual: make wa-probe GAP=30)
GAP ?= 30
FAST ?= 1024   # Fast RAM of the emulated machine in KiB for run-probe (2048 = the client's minimum)
WAIP ?= $(shell dig +short web.whatsapp.com | grep -E '^[0-9.]+$$' | head -1)
PROBE_CORE := tests/wa_probe_core.c tests/wa_probe_core.h tests/certs/wa_rsa_chain.h tests/vectors/wa_client_payload.h
# pairing (docs/PROTOCOL.md 11): the protocol modules and the QR encoder are part of the probe since the pair mode
PROBE_PROTO := proto/wabinary.c proto/identity.c proto/clientpayload.c proto/pairing.c proto/creds.c proto/prekeys.c proto/inflate.c proto/nextkeys.c proto/signal.c ui/qr.c
PROBE_INC := -Itests -Iproto -Iui
# every header the probe builds include: a changed constant (WA_PLATFORM_TYPE, 2026-11-27) must rebuild the A500 binary
PROBE_HDR := tests/wa_probe_core.h ui/lang.h proto/wabinary.h proto/identity.h proto/clientpayload.h proto/pairing.h proto/creds.h proto/prekeys.h proto/inflate.h proto/nextkeys.h proto/signal.h proto/pb.h ui/qr.h
build/wa_probe: tests/wa_probe.c $(PROBE_CORE) $(PROBE_PROTO) $(PROBE_HDR) $(CRYPTO_SRC) crypto/ref/heartbeat.h crypto/ref/tls13.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) $(PROBE_INC) tests/wa_probe.c tests/wa_probe_core.c $(PROBE_PROTO) $(CRYPTO_SRC) -o $@

NOISE_CACHE ?= build/wa_noise_cache.bin
wa-probe: build/wa_probe
	NOISE_CACHE=$(NOISE_CACHE) ./build/wa_probe $(GAP) $(WAIP)

# live capture of the first decrypted frame (pair-device IQ) for tests/wabinary_test.c: the same probe, with the
# core's transport decryption routed through tests/wa_capture.c (network, manual; overwrites the vector)
CAPTURE ?= tests/vectors/pair_device_iq.bin
build/wa_capture: tests/wa_capture.c tests/wa_probe.c $(PROBE_CORE) $(CRYPTO_SRC) crypto/ref/heartbeat.h crypto/ref/tls13.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) $(PROBE_INC) -Dnoise_transport_decrypt=wa_capture_decrypt -c tests/wa_probe_core.c -o build/wa_probe_core_capture.o
	$(HOSTCC) $(HOST_CFLAGS) $(PROBE_INC) tests/wa_probe.c tests/wa_capture.c build/wa_probe_core_capture.o $(PROBE_PROTO) $(CRYPTO_SRC) -o $@

wa-capture: build/wa_capture
	WA_CAPTURE=$(CAPTURE) NOISE_CACHE=$(NOISE_CACHE) ./build/wa_capture $(GAP) $(WAIP)

# companion pairing / login on the host (network, manual, PACED: see docs/PROTOCOL.md 11): no build/tachyon.creds ->
# new identity + QR codes in the terminal; record present -> login with it. CREDS=<file> overrides the record path.
CREDS ?= build/tachyon.creds
wa-pair: build/wa_probe
	CREDS=$(CREDS) NOISE_CACHE=$(NOISE_CACHE) ./build/wa_probe 0 $(WAIP) pair

# offline simulation of the pairing session (tests/wa_pair_sim.c): fake server on a fake WebSocket, pass-through transport
# stubs, the real pair_session() code; then whatsmeow verifies the pair-device-sign the core produced
build/wa_pair_sim: tests/wa_pair_sim.c tests/clientpayload_test.c $(PROBE_CORE) $(PROBE_PROTO) $(CRYPTO_SRC) proto/pairing.h proto/creds.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) $(PROBE_INC) -DWA_PROBE_SIM -Dnoise_transport_encrypt=sim_encrypt -Dnoise_transport_decrypt=sim_decrypt -c tests/wa_probe_core.c -o build/wa_probe_core_sim.o
	$(HOSTCC) $(HOST_CFLAGS) $(PROBE_INC) -Dmain=clientpayload_test_main -c tests/clientpayload_test.c -o build/clientpayload_test_identity_sim.o
	$(HOSTCC) $(HOST_CFLAGS) $(PROBE_INC) -D_POSIX_C_SOURCE=200809L tests/wa_pair_sim.c build/wa_probe_core_sim.o build/clientpayload_test_identity_sim.o $(PROBE_PROTO) $(CRYPTO_SRC) -o $@

.PHONY: pair-sim
pair-sim: build/wa_pair_sim
	./build/wa_pair_sim tests/vectors/pair_device_iq.bin tests/vectors/pair_success_iq.bin tests/vectors/signal_vectors.txt
	go run ./tools/pairvectors -mode verify-sign -in build/pair_sim_sign.bin -ref tests/vectors/pair_success_iq.bin
	go run ./tools/signalvectors -mode check-message -in build/msg_pkmsg.bin -want 'Hallo vom Amiga'   # libsignal (the phone) decrypts what the core sent

# same, with openssl s_client as the TLS 1.3/X25519 transport (reference run from before tls13.c existed)
wa-probe-tunnel: build/wa_probe
	./build/wa_probe $(GAP) $(WAIP) tunnel

crypto/blit/blitaes_prog.h: tools/blitaes/gen_blitaes.py tools/blitaes/sbox113.txt
	python3 $< 64 > $@

build/blitaes_test: tests/blitaes_test.c crypto/blit/blitaes.c crypto/blit/blitaes.h crypto/blit/blitaes_prog.h crypto/ref/aes.c
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) -Icrypto/blit tests/blitaes_test.c crypto/blit/blitaes.c crypto/ref/aes.c -o $@

build/blitgcm_test: tests/blitgcm_test.c crypto/blit/blitgcm.c crypto/blit/blitgcm.h crypto/blit/blitaes.c crypto/blit/blitaes.h crypto/blit/blitaes_prog.h crypto/ref/aes.c
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) -Icrypto/blit tests/blitgcm_test.c crypto/blit/blitgcm.c crypto/blit/blitaes.c crypto/ref/aes.c -o $@

build/drbg_test: tests/drbg_test.c crypto/ref/drbg.c crypto/ref/drbg.h crypto/ref/sha256.c
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/drbg_test.c crypto/ref/drbg.c crypto/ref/sha256.c -o $@

build/aes_test: tests/aes_test.c crypto/ref/aes.c crypto/ref/aes.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) tests/aes_test.c crypto/ref/aes.c -o $@

# WABinary codec (proto/, docs/PROTOCOL.md 10): captured pair-device IQ, whatsmeow reference vectors, hand built
# and malformed input, under AddressSanitizer and UBSan
SANITIZE := -fsanitize=address,undefined -fno-sanitize-recover=all -g
build/wabinary_test: tests/wabinary_test.c proto/wabinary.c proto/wabinary.h proto/wabinary_tokens.h
	@mkdir -p build
	$(HOSTCC) -O1 -Wall -Wextra -std=c99 -Iproto $(SANITIZE) tests/wabinary_test.c proto/wabinary.c -o $@

wabinary-test: build/wabinary_test
	./build/wabinary_test tests/vectors/pair_device_iq.bin tests/vectors/wabinary_ref.bin

wabinary-vectors:
	go run ./tools/wabvectors > tests/vectors/wabinary_ref.bin

# companion identity + ClientPayload (proto/identity.c, proto/clientpayload.c): byte comparison with whatsmeow's own
# proto.Marshal for the fixed test identity (tools/pairvectors), identity self-check, 64-bit decimal parsing
PROTO_PAIR_SRC := proto/identity.c proto/clientpayload.c
build/clientpayload_test: tests/clientpayload_test.c $(PROTO_PAIR_SRC) proto/identity.h proto/clientpayload.h proto/pb.h $(CRYPTO_SRC)
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) -Iproto tests/clientpayload_test.c $(PROTO_PAIR_SRC) $(CRYPTO_SRC) -o $@

.PHONY: clientpayload-test
clientpayload-test: build/clientpayload_test
	go run ./tools/pairvectors -mode clientpayload > build/clientpayload_ref.bin
	./build/clientpayload_test build/clientpayload_ref.bin

# pairing protocol code (proto/pairing.c, proto/creds.c) against a synthetic pair-success IQ signed by a test account key
# (tools/pairvectors -mode pairsuccess -> tests/vectors/pair_success_iq.bin) and the recorded pair-device IQ; the
# pair-device-sign IQ the C code answers with is verified by whatsmeow/libsignal (-mode verify-sign). ASan + UBSan.
PAIRING_TEST_SRC := tests/pairing_test.c proto/pairing.c proto/creds.c proto/identity.c proto/clientpayload.c proto/wabinary.c
build/pairing_test: $(PAIRING_TEST_SRC) proto/pairing.h proto/creds.h proto/pb.h tests/clientpayload_test.c $(CRYPTO_SRC)
	@mkdir -p build
	$(HOSTCC) -O1 -Wall -Wextra -std=c99 -Iproto -Icrypto/ref $(SANITIZE) -Dmain=clientpayload_test_main tests/clientpayload_test.c -c -o build/clientpayload_test_identity.o
	$(HOSTCC) -O1 -Wall -Wextra -std=c99 -Iproto -Icrypto/ref $(SANITIZE) $(PAIRING_TEST_SRC) build/clientpayload_test_identity.o $(CRYPTO_SRC) -o $@

.PHONY: inflate-test
build/inflate_test: tests/inflate_test.c proto/inflate.c proto/inflate.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) -fsanitize=address,undefined -Iproto tests/inflate_test.c proto/inflate.c -o $@
inflate-test: build/inflate_test
	./build/inflate_test tests/vectors/inflate.txt

# the local store (proto/store.c, docs/STORE.md): chats record file + append-only message log, files under build/
.PHONY: store-test
build/store_test: tests/store_test.c proto/store.c proto/store.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) -fsanitize=address,undefined -Iproto tests/store_test.c proto/store.c -o $@
store-test: build/store_test
	./build/store_test build

.PHONY: nextkeys-test
build/nextkeys_test: tests/nextkeys_test.c proto/nextkeys.c proto/nextkeys.h $(CRYPTO_SRC)
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) -fsanitize=address,undefined -Iproto tests/nextkeys_test.c proto/nextkeys.c $(CRYPTO_SRC) -o $@
nextkeys-test: build/nextkeys_test
	./build/nextkeys_test

# Signal session layer (proto/signal.c, docs/SIGNAL.md) against libsignal running both parties (tools/signalvectors):
# every ciphertext bit for bit, rejections, skipped keys, the session store. ASan + UBSan.
SIGNAL_TEST_SRC := tests/signal_test.c proto/signal.c proto/prekeys.c proto/wabinary.c
build/signal_test: $(SIGNAL_TEST_SRC) proto/signal.h proto/prekeys.h proto/pb.h $(CRYPTO_SRC)
	@mkdir -p build
	$(HOSTCC) -O1 -Wall -Wextra -std=c99 -Iproto -Icrypto/ref $(SANITIZE) $(SIGNAL_TEST_SRC) $(CRYPTO_SRC) -o $@

.PHONY: signal-test signal-vectors
signal-test: build/signal_test
	./build/signal_test tests/vectors/signal_vectors.txt

signal-vectors:
	go run ./tools/signalvectors > tests/vectors/signal_vectors.txt

.PHONY: pairing-test pair-success-vector
pair-success-vector:
	go run ./tools/pairvectors -mode pairsuccess > tests/vectors/pair_success_iq.bin

pairing-test: build/pairing_test
	./build/pairing_test tests/vectors/pair_success_iq.bin tests/vectors/pair_device_iq.bin build/pair_device_sign.bin
	go run ./tools/pairvectors -mode verify-sign -in build/pair_device_sign.bin -ref tests/vectors/pair_success_iq.bin

host-test: build/x25519_test build/ed25519_test build/sha256_test build/aes_test build/drbg_test build/noise_test build/rsa_test build/x509_test build/blitaes_test build/blitgcm_test
	./build/x25519_test tests/vectors/x25519_random.txt
	./build/ed25519_test tests/vectors
	./build/sha256_test
	./build/aes_test tests/vectors/aesgcm_random.txt
	./build/drbg_test tests/vectors/hmac_drbg.txt
	./build/noise_test tests/vectors/noise_random.txt
	./build/rsa_test tests/vectors/rsa_random.txt tests/vectors/rsa_pss.txt
	./build/x509_test
	./build/blitaes_test
	./build/blitgcm_test
	$(MAKE) inflate-test
	$(MAKE) store-test
	$(MAKE) nextkeys-test
	$(MAKE) clientpayload-test
	$(MAKE) pairing-test
	$(MAKE) signal-test
	$(MAKE) pair-sim
	$(MAKE) gui-test
	$(MAKE) tls13-test

vectors:
	go run ./tools/genvectors -mode x25519 -n 256 > tests/vectors/x25519_random.txt
	go run ./tools/genvectors -mode ed25519 -n 64 > tests/vectors/ed25519_random.txt
	go run ./tools/genvectors -mode xeddsa -n 64 > tests/vectors/xeddsa_random.txt
	go run ./tools/genvectors -mode xeddsa-sign -n 64 > tests/vectors/xeddsa_sign.txt
	go run ./tools/genvectors -mode sha512 -n 32 > tests/vectors/sha512_random.txt
	go run ./tools/genvectors -mode inflate > tests/vectors/inflate.txt
	go run ./tools/genvectors -mode aesgcm -n 64 > tests/vectors/aesgcm_random.txt
	go run ./tools/genvectors -mode rsapss -n 24 > tests/vectors/rsa_pss.txt

bench/tls_vector.h: tests/vectors/tls_session.bin tools/gen_tls_vector.py
	python3 tools/gen_tls_vector.py $< tv > $@

bench/tls13_vector.h: tests/vectors/tls13_session.bin tools/gen_tls_vector.py
	python3 tools/gen_tls_vector.py $< tv13 > $@

bench/signal_vector.h: tests/vectors/signal_vectors.txt tools/gen_signal_vector.py
	python3 tools/gen_signal_vector.py $< > $@

crypto/ref/ed25519_btable.h: tools/gen_btable.c crypto/ref/ed25519.c
	$(HOSTCC) -O2 -Icrypto/ref tools/gen_btable.c crypto/ref/x25519_ref.c crypto/ref/sha512.c crypto/ref/ed25519.c crypto/ref/yield.c -o build/gen_btable
	./build/gen_btable > $@

# QR encoder (ui/qr.c) on the host: every code is decoded by zbarimg (brew install zbar) and compared module
# by module with python-qrcode, installed into a venv under build/
QR_PY := build/qr-venv/bin/python
build/qr-venv/.ok:
	python3 -m venv build/qr-venv && build/qr-venv/bin/pip install -q qrcode==8.2 && touch $@

build/qr_test: tests/qr_test.c ui/qr.c ui/qr.h
	@mkdir -p build
	$(HOSTCC) $(HOST_CFLAGS) -D_POSIX_C_SOURCE=200809L tests/qr_test.c ui/qr.c -o $@

.PHONY: qr-test
qr-test: build/qr_test build/qr-venv/.ok
	./build/qr_test $(QR_PY) build/qr

# client GUI (ui/gui.c, docs/UI.md "Client-Oberfläche") on the host screen (ui/screen_host.c): scripted session with
# renderings build/gui-*.ppm; the Topaz 8 glyphs come from the Kickstart ROM (TOPAZ_ROM, placeholder font without one)
GUI_SRC := ui/gui.c ui/font8.c ui/ftext.c ui/screen_host.c
GUI_HDR := ui/gui.h ui/emoji16.h ui/lang.h ui/font8.h ui/ftext.h ui/screen.h ui/screen_host.h ui/host/exec/types.h
GUI_HOST_CFLAGS := $(HOST_CFLAGS) -DTACHYON_HOST -Iui -Iui/host -Ibuild
build/topaz8_font.h: tools/topaz_from_rom.py
	@mkdir -p build
	python3 $< > $@

build/gui_test: tests/gui_test.c $(GUI_SRC) $(GUI_HDR) build/topaz8_font.h
	@mkdir -p build
	$(HOSTCC) $(GUI_HOST_CFLAGS) $(SANITIZE) tests/gui_test.c $(GUI_SRC) -o $@

.PHONY: gui-test gui-png
gui-test: build/gui_test
	@mkdir -p build/de; rm -f build/gui-??-*.ppm build/gui-??-*.png build/de/gui-??-*.ppm build/de/gui-??-*.png   # stale numbering from older runs
	./build/gui_test build
	./build/gui_test build/de de

# the 16x8 emoji glyphs: regenerate ui/emoji16.h after editing the map, the pens or the shapes
.PHONY: emoji16
emoji16:
	python3 tools/emoji16_gen.py ui/emoji_pens.txt ui/emoji_shapes.txt ui/emoji_map.txt ui/emoji16.h

# bubble-shape variants for the user to pick from (tests/gui_bubbles.c): build/gui-bubbles-*.png + one comparison
build/gui_bubbles: tests/gui_bubbles.c $(GUI_SRC) $(GUI_HDR) build/topaz8_font.h
	@mkdir -p build
	$(HOSTCC) $(GUI_HOST_CFLAGS) tests/gui_bubbles.c $(GUI_SRC) -o $@

.PHONY: gui-bubbles
gui-bubbles: build/gui_bubbles
	./build/gui_bubbles build
	for f in build/gui-bubbles-*.ppm; do python3 tools/ppm2png.py $$f $${f%.ppm}.png; done
	python3 tools/gui_bubbles_compare.py build/gui-bubbles-vergleich.png build/gui-bubbles-*.ppm

# the renderings as PNG (rows doubled: the PAL hires aspect), build/gui-*.png
gui-png: gui-test
	for f in build/gui-*.ppm build/de/gui-*.ppm; do python3 tools/ppm2png.py $$f $${f%.ppm}.png; done

# the screenshots in the docs and the README: English in docs/img, German in docs/img/de (docs/UI.md "Sprache")
.PHONY: gui-docs-img
gui-docs-img: gui-png
	@mkdir -p docs/img/de
	for n in idle help history emoji; do cp build/gui-??-$$n.png docs/img/gui-$$n.png; cp build/de/gui-??-$$n.png docs/img/de/gui-$$n.png; done

# ---- amiga -----------------------------------------------------------------
$(AMIGA_ASM): $(UNITY_SRC) $(CRYPTO_SRC) $(BENCH_SRC) crypto/ref/x25519.h crypto/ref/ed25519.h crypto/ref/tls13.h bench/xeddsa_vector.h bench/tls_vector.h bench/tls13_vector.h bench/signal_vector.h proto/signal.c proto/signal.h proto/prekeys.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $(UNITY_SRC) -o=$@

crypto/m68k/fe16.s: tools/gen_fe16_asm.py
	python3 $< > $@

crypto/m68k/sha256.s: tools/gen_sha256_asm.py
	python3 $< > $@

crypto/m68k/aes.s: tools/gen_aes_asm.py
	python3 $< > $@

build/amiga/x25519bench: bench/amiga/startup.s $(AMIGA_ASM) crypto/m68k/fe16.s crypto/m68k/sha256.s crypto/m68k/aes.s crypto/m68k/mont.s
	$(VASM) $(VASMFLAGS) -o $@ $<

amiga: build/amiga/x25519bench

# fast correctness run on the host: amitools vamos (Musashi 68000, exec/dos emulated in Python).
# No custom chips, no cycle timing - use it for asm-vs-C vector checks, FS-UAE for numbers.
VAMOS := $(HOME)/opt/amitools-venv/bin/vamos
vamos: build/amiga/x25519bench
	mkdir -p build/vamos-sys && cp $< build/vamos-sys/test && rm -f build/vamos-sys/result.txt
	cd build/vamos-sys && $(VAMOS) -q -V sys:. -s 64 test > vamos.log 2>&1; grep -E 'PASS|FAIL|RESULT' result.txt

# Blitter AES experiment: own small binary
build/amiga/blitaes.s: bench/amiga/blit_unity.c crypto/blit/blitaes.c crypto/blit/blitaes_prog.h bench/blitaes_bench.c crypto/ref/aes.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) -Icrypto/blit bench/amiga/blit_unity.c -o=$@

build/amiga/blitaes: bench/amiga/startup_blit.s build/amiga/blitaes.s crypto/m68k/fe16.s crypto/m68k/aes.s crypto/m68k/blitexec.s
	$(VASM) $(VASMFLAGS) -o $@ bench/amiga/startup_blit.s

run-blitaes: build/amiga/blitaes
	tools/run-fsuae.sh $< 300

# Blitter AES-GCM library benchmark (crypto/blit/blitgcm.c on the real Copper/Blitter)
build/amiga/blitgcm.s: bench/amiga/blitgcm_unity.c crypto/blit/blitgcm.c crypto/blit/blitgcm.h crypto/blit/blitaes.c crypto/blit/blitaes_prog.h bench/blitgcm_bench.c crypto/ref/aes.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) -Icrypto/blit bench/amiga/blitgcm_unity.c -o=$@

build/amiga/blitgcm: bench/amiga/startup_blitgcm.s build/amiga/blitgcm.s crypto/m68k/aes.s crypto/m68k/blitexec.s crypto/m68k/blitgcm.s
	$(VASM) $(VASMFLAGS) -o $@ bench/amiga/startup_blitgcm.s

run-blitgcm: build/amiga/blitgcm
	tools/run-fsuae.sh $< 300

run: build/amiga/x25519bench
	tools/run-fsuae.sh $< 600

# WhatsApp probe on the Amiga: the host probe's core over bsdsocket.library (net/bsdsock_io.c), TheWire13 as the
# stack, FS-UAE's emulated A2065 on slirp (tools/run-fsuae-net.sh, docs/NETWORK.md). Network, several minutes.
PROBE_UNITY := bench/amiga/wa_probe_unity.c
build/amiga/wa_probe.s: $(PROBE_UNITY) $(CRYPTO_SRC) $(PROBE_CORE) $(PROBE_PROTO) $(PROBE_HDR) ui/screen.c ui/screen.h ui/amiga13.h ui/gui.c ui/gui.h ui/emoji16.h ui/lang.h ui/font8.c ui/font8.h ui/ftext.c ui/ftext.h net/bsdsock_io.c net/bsdsock_io.h net/bsdsocket13.h bench/wa_probe_amiga.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $(PROBE_INC) $(PROBE_UNITY) -o=$@

build/amiga/wa_probe: bench/amiga/startup_probe.s build/amiga/wa_probe.s crypto/m68k/fe16.s crypto/m68k/sha256.s crypto/m68k/aes.s crypto/m68k/mont.s bench/amiga/vbtick.s
	$(VASM) $(VASMFLAGS) -o $@ $<

amiga-probe: build/amiga/wa_probe

run-probe: build/amiga/wa_probe build/amiga/utility.library build/amiga/sana2_hold build/amiga/a2065fix.device
	GAP=$(GAP) NET_FAST=$(FAST) tools/run-fsuae-net.sh $< 600

# companion pairing / login on the emulated A500 (network, manual, PACED - docs/PROTOCOL.md 11): the QR code appears on the
# emulated screen, the phone scans the FS-UAE window; build/tachyon-a500.creds carries the credentials between runs
run-pair: build/amiga/wa_probe build/amiga/utility.library build/amiga/sana2_hold build/amiga/a2065fix.device
	PAIR=1 GAP=0 NET_FAST=$(FAST) tools/run-fsuae-net.sh $< 900

# the interim chat on the emulated A500 (network, manual, PACED - docs/SIGNAL.md): login with the stored credentials, then
# CHAT_SEND goes to CHAT_TO (the user's own phone for the first attempts), typed lines follow, incoming texts are printed
CHAT_LINGER ?= 180
run-chat: build/amiga/wa_probe build/amiga/utility.library build/amiga/sana2_hold build/amiga/a2065fix.device
	@test -n "$(CHAT_TO)" || { echo "usage: make run-chat CHAT_TO=<number> [CHAT_SEND='text'] [CHAT_LINGER=180] FAST=2048"; exit 2; }
	PAIR=1 GAP=0 NET_FAST=$(FAST) CHAT_TO=$(CHAT_TO) CHAT_SEND='$(CHAT_SEND)' CHAT_LINGER=$(CHAT_LINGER) tools/run-fsuae-net.sh $< $$(( $(CHAT_LINGER) + 700 ))

# utility.library V37 for Kickstart 1.3 (tools/amiga/utility13.*): 2.0-era SANA-II drivers (a2065.device) need it
build/amiga/utility13_c.s: tools/amiga/utility13.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $< -o=$@

build/amiga/utility.library: tools/amiga/utility13.s build/amiga/utility13_c.s
	$(VASM) $(VASMFLAGS) -o $@ $<

utility13: build/amiga/utility.library

# its test (tools/amiga/utility13_test.c): the startup is bench/amiga/startup.s with the include swapped
build/amiga/utility13_test.s: tools/amiga/utility13_test.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $< -o=$@

build/amiga/utility13_test: bench/amiga/startup.s build/amiga/utility13_test.s
	sed 's#build/amiga/x25519bench.s#build/amiga/utility13_test.s#' bench/amiga/startup.s > build/amiga/startup_utility13_test.s
	$(VASM) $(VASMFLAGS) -o $@ build/amiga/startup_utility13_test.s

utility13-test: build/amiga/utility13_test build/amiga/utility.library
	rm -rf build/vamos-util && mkdir -p build/vamos-util/libs && cp build/amiga/utility.library build/vamos-util/libs/ && cp $< build/vamos-util/test
	cd build/vamos-util && $(VAMOS) -q -V sys:. -a libs:sys:libs -s 64 -O 'utility.library=mode:amiga' test > vamos.log 2>&1; cat result.txt   # mode:amiga = load ours, not vamos' fake

# a2065fix.device (tools/amiga/sanafix.*): SANA-II wrapper that fixes S2_CONFIGINTERFACE for TheWire13
build/amiga/sanafix_c.s: tools/amiga/sanafix.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $< -o=$@

build/amiga/a2065fix.device: tools/amiga/sanafix.s build/amiga/sanafix_c.s
	$(VASM) $(VASMFLAGS) -o $@ $<

sanafix: build/amiga/a2065fix.device

# SANA-II driver probe (tools/amiga/sana2_probe.c): the driver alone on the emulated A2065, no stack
build/amiga/sana2_probe.s: tools/amiga/sana2_probe.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $< -o=$@

build/amiga/sana2_probe: bench/amiga/startup.s build/amiga/sana2_probe.s
	sed 's#build/amiga/x25519bench.s#build/amiga/sana2_probe.s#' bench/amiga/startup.s > build/amiga/startup_sana2_probe.s
	$(VASM) $(VASMFLAGS) -o $@ build/amiga/startup_sana2_probe.s

sana2-probe: build/amiga/sana2_probe

# the installer of the release disk (tools/amiga/install.c, docs/RELEASE.md): a CON: dialogue, copies our files and the
# user's Workbench 1.3 commands onto the hard disk, writes S:thewire13.conf and S:Startup-Sequence
build/amiga/install.s: tools/amiga/install.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $< -o=$@

build/amiga/install: bench/amiga/startup.s build/amiga/install.s
	sed 's#build/amiga/x25519bench.s#build/amiga/install.s#' bench/amiga/startup.s > build/amiga/startup_install.s
	$(VASM) $(VASMFLAGS) -o $@ build/amiga/startup_install.s

# WaitReady (tools/amiga/waitready.c): StartTachyon's wait for the client's Tachyon:ready marker before the stack starts
build/amiga/waitready.s: tools/amiga/waitready.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $< -o=$@

build/amiga/waitready: bench/amiga/startup.s build/amiga/waitready.s
	sed 's#build/amiga/x25519bench.s#build/amiga/waitready.s#' bench/amiga/startup.s > build/amiga/startup_waitready.s
	$(VASM) $(VASMFLAGS) -o $@ build/amiga/startup_waitready.s

# the release: build/release/tachyon-install.adf (tools/mk-release.sh) with the client, the installer, TheWire13's
# redistributable files (fetched from Aminet when build/thewire13 is missing) and LICENSES.txt; nothing of Commodore's
.PHONY: release release-test
release: build/amiga/wa_probe build/amiga/utility.library build/amiga/a2065fix.device build/amiga/sana2_hold build/amiga/install build/amiga/waitready
	tools/mk-release.sh

# installs the ADF onto an empty HDF in FS-UAE (answers from tools/release/test.answers, Workbench 1.3 in DF1, Extras in
# DF2), then boots the HDF and checks stack, clock and client (network: slirp, no WhatsApp login)
release-test: release
	tools/test-release.sh

# holder: configures the interface with its ROM address and keeps the device open (NET_HOLD=1 in the run script)
build/amiga/sana2_hold.s: tools/amiga/sana2_hold.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) $< -o=$@

build/amiga/sana2_hold: bench/amiga/startup.s build/amiga/sana2_hold.s
	sed 's#build/amiga/x25519bench.s#build/amiga/sana2_hold.s#' bench/amiga/startup.s > build/amiga/startup_sana2_hold.s
	$(VASM) $(VASMFLAGS) -o $@ build/amiga/startup_sana2_hold.s

run-sana2: build/amiga/sana2_probe build/amiga/utility.library
	NET_NOSTACK=1 tools/run-fsuae-net.sh $< 120

# smoke test without a stack: vamos has no bsdsocket.library, the probe must report that and exit cleanly
vamos-probe: build/amiga/wa_probe
	mkdir -p build/vamos-sys && cp $< build/vamos-sys/test && rm -f build/vamos-sys/result.txt build/vamos-sys/done
	head -c 64 /dev/urandom > build/vamos-sys/seed.bin
	cd build/vamos-sys && $(VAMOS) -q -V sys:. -s 64 test > vamos.log 2>&1; cat result.txt

# client screen skeleton (ui/screen.c, docs/UI.md "Bildschirm"): Intuition custom screen 640x256x4 on Kickstart 1.3,
# draws title/palette/text/QR matrix, waits 10 s for a key, logs timings and Chip usage to SYS:result.txt
build/amiga/screen_demo.s: bench/amiga/screen_demo_unity.c bench/amiga/screen_demo.c ui/screen.c ui/screen.h ui/amiga13.h
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) bench/amiga/screen_demo_unity.c -o=$@

build/amiga/screen_demo: bench/amiga/startup_screen.s build/amiga/screen_demo.s
	$(VASM) $(VASMFLAGS) -o $@ $<

amiga-screen: build/amiga/screen_demo

run-screen: build/amiga/screen_demo
	tools/run-fsuae.sh $< 60

# client GUI demo (ui/gui.c, docs/UI.md "Client-Oberfläche"): scripted conversation, timings of paint/scroll/key echo,
# then 60 s interactive with a fake incoming message every 7 s; SYS:result.txt holds the numbers
build/amiga/gui_demo.s: bench/amiga/gui_demo_unity.c bench/amiga/gui_demo.c ui/screen.c ui/screen.h ui/amiga13.h ui/gui.c ui/gui.h ui/emoji16.h ui/lang.h ui/font8.c ui/font8.h ui/ftext.c ui/ftext.h
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) bench/amiga/gui_demo_unity.c -o=$@

build/amiga/gui_demo: bench/amiga/startup_gui.s build/amiga/gui_demo.s
	$(VASM) $(VASMFLAGS) -o $@ $<

.PHONY: amiga-gui run-gui
amiga-gui: build/amiga/gui_demo

run-gui: build/amiga/gui_demo
	tools/run-fsuae.sh $< 150

# the local store on the A500 (docs/STORE.md): three starts against SYS:tachyon.chats/.msgs, times of flush and load
build/amiga/store_demo.s: bench/amiga/store_demo_unity.c bench/amiga/store_demo.c proto/store.c proto/store.h ui/screen.c ui/gui.c ui/gui.h ui/emoji16.h ui/lang.h ui/font8.c ui/ftext.c
	@mkdir -p build/amiga
	$(VC) $(VCFLAGS) bench/amiga/store_demo_unity.c -o=$@

build/amiga/store_demo: bench/amiga/startup_store.s build/amiga/store_demo.s
	$(VASM) $(VASMFLAGS) -o $@ $<

.PHONY: amiga-store run-store
amiga-store: build/amiga/store_demo

run-store: build/amiga/store_demo
	tools/run-fsuae.sh $< 120

clean:
	rm -rf build
