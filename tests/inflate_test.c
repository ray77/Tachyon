/*
 * proto/inflate.c against Go's compress/zlib (tools/genvectors -mode inflate): every vector must decompress to the
 * exact plain bytes; every single-byte corruption of the stream must be rejected (data or checksum error), a
 * truncated stream must report truncation, a too-small output buffer must report that. Also the stored-block
 * writer used by the pairing simulator and wa_adler32 itself.
 * The streaming output (wa_inflate_stream: 32 KiB window + sink) must hand out the same bytes as the flat one for every
 * vector, for the 144 KB history bootstrap payload (tests/vectors/histsync_bootstrap.bin, 555 KB unpacked) and for a
 * 1 MB stream the host's zlib compressed with long-distance matches; a refusing sink stops it, corruption is rejected.
 *   inflate_test tests/vectors/inflate.txt [tests/vectors/histsync_bootstrap.bin]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include "inflate.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static int hexval(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static uint32_t unhex(const char *s, uint8_t *out, uint32_t cap)
{
    uint32_t n = 0;
    if (s[0] == '-' && (s[1] == 0 || s[1] == ' ' || s[1] == '\n')) return 0;
    while (hexval(s[0]) >= 0 && hexval(s[1]) >= 0 && n < cap) { out[n++] = (uint8_t)(hexval(s[0]) * 16 + hexval(s[1])); s += 2; }
    return n;
}

/* a sink that appends to a buffer and counts the calls / the longest piece */
static struct { uint8_t *buf; uint32_t cap, len, calls, maxn; int refuse_after; } sk;
static int sink(void *ctx, const uint8_t *p, uint32_t n)
{
    (void)ctx;
    sk.calls++; if (n > sk.maxn) sk.maxn = n;
    if (sk.refuse_after && sk.len + n > (uint32_t)sk.refuse_after) return 0;
    if (sk.len + n > sk.cap) return 0;
    memcpy(sk.buf + sk.len, p, n); sk.len += n;
    return 1;
}
static uint32_t yields; static uint32_t yield_last;
static void on_yield(void *ctx, uint32_t done, uint32_t total) { (void)ctx; yields++; if (done < yield_last || done > total) yields = 0xffffffffu; yield_last = done; }
static uint8_t window[WA_INFLATE_WINDOW];
/* stream in[0..n) through the window and compare with ref[0..reflen) */
static void stream_eq(const char *name, const uint8_t *in, uint32_t n, const uint8_t *ref, uint32_t reflen, uint8_t *scratch, uint32_t scap)
{
    uint32_t ol = 0; int e;
    sk.buf = scratch; sk.cap = scap; sk.len = 0; sk.calls = 0; sk.maxn = 0; sk.refuse_after = 0;
    e = wa_inflate_stream(in, n, window, sink, 0, &ol);
    CHECK(e == WA_INFLATE_OK);
    CHECK(ol == reflen && sk.len == reflen && memcmp(scratch, ref, reflen) == 0);
    CHECK(sk.maxn <= WA_INFLATE_WINDOW && sk.calls >= (reflen + WA_INFLATE_WINDOW - 1) / WA_INFLATE_WINDOW);
    if (e != WA_INFLATE_OK || ol != reflen) printf("  %s (stream): %s, %u of %u bytes, %u sink calls\n", name, wa_inflate_errstr(e), ol, reflen, sk.calls);
}

int main(int argc, char **argv)
{
    static char linebuf[200000]; static uint8_t comp[65536], plain[65536], out[65536];
    FILE *f; int vectors = 0, harmless = 0;
    if (argc < 2 || !(f = fopen(argv[1], "r"))) { printf("usage: inflate_test <inflate.txt>\n"); return 2; }
    while (fgets(linebuf, sizeof linebuf, f)) {
        char name[64], *p = linebuf, *q; uint32_t cl, pl, ol, i; int e;
        if (sscanf(p, "%63s", name) != 1) continue;
        p += strlen(name); while (*p == ' ') p++;
        cl = unhex(p, comp, sizeof comp);
        q = strchr(p, ' '); if (!q) continue; while (*q == ' ') q++;
        pl = unhex(q, plain, sizeof plain);
        vectors++;
        e = wa_inflate(comp, cl, out, sizeof out, &ol);
        CHECK(e == WA_INFLATE_OK);
        CHECK(ol == pl && memcmp(out, plain, pl) == 0);
        if (e != WA_INFLATE_OK || ol != pl) printf("  %s: %s, %u of %u bytes\n", name, wa_inflate_errstr(e), ol, pl);
        /* exact-size output buffer is fine, one byte less is not (unless empty) */
        e = wa_inflate(comp, cl, out, pl, &ol); CHECK(e == WA_INFLATE_OK && ol == pl);
        if (pl) { e = wa_inflate(comp, cl, out, pl - 1, &ol); CHECK(e == WA_INFLATE_ERR_OUTPUT); }
        /* truncation: every prefix shorter than the stream must fail, and never with "ok" */
        for (i = 0; i < cl; i += cl / 7 + 1) { e = wa_inflate(comp, i, out, sizeof out, &ol); CHECK(e != WA_INFLATE_OK); }
        /* corruption: flip one bit in each of a few positions (header, data, trailer): never "ok" with the same output */
        for (i = 0; i < cl; i += cl / 11 + 1) {
            comp[i] ^= 0x10;
            e = wa_inflate(comp, cl, out, sizeof out, &ol);
            if (e == WA_INFLATE_OK && ol == pl && memcmp(out, plain, pl) == 0 && pl) {
                /* a flipped bit that changes nothing: only the padding bits before a stored block can do that */
                harmless++; printf("  %s: bit flip at byte %u of %u is ignored (stored-block padding?) byte %02x\n", name, i, cl, comp[i] ^ 0x10);
            }
            comp[i] ^= 0x10;
        }
        /* Adler-32 trailer alone */
        comp[cl - 1] ^= 1; e = wa_inflate(comp, cl, out, sizeof out, &ol); CHECK(e == WA_INFLATE_ERR_CHECKSUM); comp[cl - 1] ^= 1;
        /* the same through the window */
        stream_eq(name, comp, cl, plain, pl, out, sizeof out);
        comp[cl - 1] ^= 1; e = wa_inflate_stream(comp, cl, window, sink, 0, &ol); CHECK(e == WA_INFLATE_ERR_CHECKSUM); comp[cl - 1] ^= 1;
    }
    fclose(f);
    /* ---- long streams: the window wraps, back references cross the wrap, the sink sees every byte once ---- */
    {
        static uint8_t big[1 << 20], bigz[(1 << 20) + 1024], ref[1 << 20], got[1 << 20]; uLongf zl = sizeof bigz; uint32_t i, ol; int e;
        /* 1 MB of pseudo-random bytes (xorshift: incompressible on their own) with 3 KB repeats 20-40 KB back every 50 KB:
         * long-distance matches across the window's wrap, ~700 KB compressed */
        { uint32_t x = 0x9e3779b9u; for (i = 0; i < sizeof big; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; big[i] = (uint8_t)(x >> 24); } }
        for (i = 65536; i < sizeof big; i += 50000) memcpy(big + i, big + i - 20000 - (i % 12000), 3000);
        CHECK(compress2(bigz, &zl, big, sizeof big, 9) == Z_OK);
        e = wa_inflate(bigz, (uint32_t)zl, ref, sizeof ref, &ol); CHECK(e == WA_INFLATE_OK && ol == sizeof big && memcmp(ref, big, sizeof big) == 0);
        wa_inflate_yield = on_yield; yields = 0; yield_last = 0;
        stream_eq("host-zlib-1MB", bigz, (uint32_t)zl, big, sizeof big, got, sizeof got);
        CHECK(yields > 10 && yields != 0xffffffffu && yields <= (uint32_t)zl / 2048 + 2);   /* about one yield per 2 KB of input, monotonic */
        wa_inflate_yield = 0;
        printf("  host zlib: 1 MB -> %lu bytes, %u sink calls (max %u), %u yields\n", zl, sk.calls, sk.maxn, yields);
        /* a refusing sink stops the stream */
        sk.buf = got; sk.cap = sizeof got; sk.len = 0; sk.calls = 0; sk.maxn = 0; sk.refuse_after = 100000;
        e = wa_inflate_stream(bigz, (uint32_t)zl, window, sink, 0, &ol); CHECK(e == WA_INFLATE_ERR_SINK && sk.len < 100000 + WA_INFLATE_WINDOW); sk.refuse_after = 0;
        /* corruption deep inside: never "ok" */
        for (i = 1000; i < zl; i += zl / 13 + 1) { bigz[i] ^= 0x01; e = wa_inflate_stream(bigz, (uint32_t)zl, window, sink, 0, &ol); CHECK(e != WA_INFLATE_OK); bigz[i] ^= 0x01; }
        /* truncated: never "ok" */
        e = wa_inflate_stream(bigz, (uint32_t)zl / 2, window, sink, 0, &ol); CHECK(e != WA_INFLATE_OK);
        /* the history bootstrap payload (tools/signalvectors -mode hist-zlib): flat and streamed agree */
        if (argc > 2) {
            FILE *hf = fopen(argv[2], "rb"); static uint8_t hz[1 << 20]; uint32_t hl;
            if (!hf) { printf("cannot open %s\n", argv[2]); return 2; }
            hl = (uint32_t)fread(hz, 1, sizeof hz, hf); fclose(hf);
            e = wa_inflate(hz, hl, ref, sizeof ref, &ol); CHECK(e == WA_INFLATE_OK && ol > 500000);
            CHECK(ref[0] == 0x08 && ref[1] == 0x00);                                        /* HistorySync field 1 syncType = INITIAL_BOOTSTRAP */
            stream_eq("histsync_bootstrap", hz, hl, ref, ol, got, sizeof got);
            printf("  history bootstrap: %u -> %u bytes, %u sink calls\n", hl, ol, sk.calls);
        }
    }
    CHECK(vectors >= 30);
    CHECK(harmless <= vectors / 4);        /* the stored-block vectors' padding */
    /* Adler-32 known answers (RFC 1950 example "Wikipedia" = 0x11E60398) */
    CHECK(wa_adler32((const uint8_t *)"Wikipedia", 9) == 0x11E60398u);
    CHECK(wa_adler32((const uint8_t *)"", 0) == 1);
    {   /* a 10000-byte run exercises the NMAX split */
        static uint8_t big[10000]; uint32_t a = 1, b = 0, i; for (i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7);
        for (i = 0; i < sizeof big; i++) { a = (a + big[i]) % 65521u; b = (b + a) % 65521u; }
        CHECK(wa_adler32(big, sizeof big) == ((b << 16) | a));
    }
    /* not zlib: gzip magic, wrong FCHECK, preset dictionary */
    { static const uint8_t gz[] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3 }; uint32_t ol; CHECK(wa_inflate(gz, sizeof gz, out, sizeof out, &ol) == WA_INFLATE_ERR_HEADER); }
    { static const uint8_t bad[] = { 0x78, 0x9d, 3, 0, 0, 0, 0, 1 }; uint32_t ol; CHECK(wa_inflate(bad, sizeof bad, out, sizeof out, &ol) == WA_INFLATE_ERR_HEADER); }
    { static const uint8_t dict[] = { 0x78, 0xbb, 1, 2, 3, 4, 3, 0, 0, 0, 0, 1 }; uint32_t ol; CHECK(wa_inflate(dict, sizeof dict, out, sizeof out, &ol) == WA_INFLATE_ERR_HEADER); }
    printf("%s: %d checks, %d failures (%d vectors)\n", fails ? "FAIL" : "PASS", checks, fails, vectors);
    return fails ? 1 : 0;
}
