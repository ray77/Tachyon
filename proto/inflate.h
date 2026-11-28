/*
 * Tachyon - zlib inflate (RFC 1950 wrapper, RFC 1951 deflate) for WhatsApp's compressed frames: a decrypted frame
 * whose flags byte has bit 1 set (WAB_FLAG_COMPRESSED) carries a zlib stream instead of the bare binary node
 * (whatsmeow message.go: zlib.NewReader), and for the phone's history bootstrap (HistorySyncNotification's inline
 * payload, hundreds of KB unpacked). Freestanding, 32-bit arithmetic only, no tables beyond the fixed deflate ones;
 * canonical Huffman decoding after Mark Adler's puff.c with a 512-entry lookup table in front of it (codes up to 9
 * bits in one step, the rest bit by bit - the 68000 spends its time here). Stored, fixed and dynamic blocks; the
 * Adler-32 trailer is checked. Two outputs: a flat buffer (wa_inflate) or a 32 KiB window with a sink callback
 * (wa_inflate_stream: the stream may be any length, the consumer parses as it goes). Not re-entrant (static tables).
 */
#ifndef TACHYON_INFLATE_H
#define TACHYON_INFLATE_H
#include <stdint.h>

enum {
    WA_INFLATE_OK = 0,
    WA_INFLATE_ERR_HEADER,      /* not a zlib stream (method, window, FCHECK, preset dictionary) */
    WA_INFLATE_ERR_DATA,        /* invalid deflate data (bad block type, code, distance ...) */
    WA_INFLATE_ERR_TRUNCATED,   /* the input ends inside the stream */
    WA_INFLATE_ERR_OUTPUT,      /* the output does not fit into cap bytes */
    WA_INFLATE_ERR_CHECKSUM,    /* Adler-32 mismatch */
    WA_INFLATE_ERR_SINK         /* wa_inflate_stream: the sink returned 0 */
};

/* in[0..in_len) is a complete zlib stream; the decompressed bytes go to out[0..cap), *out_len receives their count.
 * Returns WA_INFLATE_OK or an error above (then *out_len is what was produced so far). */
int wa_inflate(const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t cap, uint32_t *out_len);
const char *wa_inflate_errstr(int e);

/* streaming: the decompressed bytes go through window[0..WA_INFLATE_WINDOW) (the caller's 32 KiB; deflate's longest
 * back reference) and are handed to sink(ctx, p, n) each time the window fills and once at the end - in order, each
 * byte exactly once, n <= WA_INFLATE_WINDOW. sink returns 0 to stop (WA_INFLATE_ERR_SINK). *out_len receives the
 * total. The Adler-32 is accumulated on the way and checked at the end: the sink has seen everything by then, so a
 * consumer that keeps data must treat WA_INFLATE_ERR_CHECKSUM as "discard what you kept". */
#define WA_INFLATE_WINDOW 32768
typedef int (*wa_inflate_sink)(void *ctx, const uint8_t *p, uint32_t n);
int wa_inflate_stream(const uint8_t *in, uint32_t in_len, uint8_t *window, wa_inflate_sink sink, void *ctx, uint32_t *out_len);
/* optional hook called about every 2 KB of input consumed (both APIs): heartbeat / progress on the 68000; ctx is the
 * stream's ctx (0 for wa_inflate) */
extern void (*wa_inflate_yield)(void *ctx, uint32_t in_done, uint32_t in_total);

/* Adler-32 of p[0..n) (RFC 1950), also used by tests and the stored-block writer in the simulator. */
uint32_t wa_adler32(const uint8_t *p, uint32_t n);
uint32_t wa_adler32_update(uint32_t adler, const uint8_t *p, uint32_t n);   /* continue from an earlier value (start at 1) */

#endif
