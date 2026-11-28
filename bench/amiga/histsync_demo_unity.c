/*
 * Unity build for the history bootstrap demo: the crypto the decryption timing needs (SHA-256/HMAC, AES, the yield
 * hook), the inflate/parser/file modules, the client screen and chat interface, then bench/amiga/histsync_demo.c.
 * Without a linker (docs/TOOLCHAIN.md) all modules are one translation unit; bench/amiga/startup_histsync.s
 * includes the assembler output together with the SHA-256 and AES backends.
 */
#include "../../crypto/ref/sha256.c"
#include "../../crypto/ref/aes.c"
#include "../../crypto/ref/yield.c"
#include "../../proto/inflate.c"
#include "../../proto/histsync.c"
#include "../../proto/histfile.c"
#include "../../ui/screen.c"
#include "../../ui/font8.c"
#include "../../ui/ftext.c"
#include "../../ui/gui.c"
#include "histsync_demo.c"
