#include "inflate.h"

#define MAXBITS   15
#define MAXLCODES 286
#define MAXDCODES 30
#define MAXCODES  (MAXLCODES + MAXDCODES)
#define FIXLCODES 288
#define FASTBITS  9                 /* codes up to 9 bits are decoded with one table lookup (zlib's ENOUGH-style first level) */

typedef struct {
    const uint8_t *in; uint32_t in_len, in_pos;
    uint32_t bitbuf, bitcnt;
    /* output: flat (out/cap) or through the 32 KiB window to the sink (win != 0) */
    uint8_t *out; uint32_t cap, len;
    uint8_t *win; uint32_t wpos, flushed, total; wa_inflate_sink sink; void *ctx; uint32_t adler, next_yield;
    int err;
} inf_state;

typedef struct { uint16_t count[MAXBITS + 1]; uint16_t symbol[FIXLCODES]; uint16_t fast[1 << FASTBITS]; } huffman;

static huffman lencode, distcode;           /* dynamic-block tables (not re-entrant) */
static huffman fixlen, fixdist;             /* the fixed code, built on first use */
static uint16_t lengths[MAXCODES];

void (*wa_inflate_yield)(void *ctx, uint32_t in_done, uint32_t in_total);

/* `need` (<= 13) bits, least significant first */
static uint32_t inf_bits(inf_state *s, uint32_t need)
{
    uint32_t val = s->bitbuf;
    while (s->bitcnt < need) {
        if (s->in_pos == s->in_len) { s->err = WA_INFLATE_ERR_TRUNCATED; return 0; }
        val |= (uint32_t)s->in[s->in_pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = val >> need;
    s->bitcnt -= need;
    return val & ((1u << need) - 1);
}

/* canonical decoding: walk the code lengths, counting how many codes are shorter (puff.c inf_decode()) */
static int32_t inf_decode_slow(inf_state *s, const huffman *h)
{
    int32_t code = 0, first = 0, index = 0, count; uint32_t len, bitbuf, bitcnt;
    while (s->bitcnt <= 24 && s->in_pos < s->in_len) {                  /* refill once; the walk below takes at most MAXBITS */
        s->bitbuf |= (uint32_t)s->in[s->in_pos++] << s->bitcnt; s->bitcnt += 8;
    }
    bitbuf = s->bitbuf; bitcnt = s->bitcnt;
    for (len = 1; len <= MAXBITS; len++) {
        if (!bitcnt) { s->err = WA_INFLATE_ERR_TRUNCATED; return -1; }
        code |= (int32_t)(bitbuf & 1); bitbuf >>= 1; bitcnt--;
        count = h->count[len];
        if (code - count < first) { s->bitbuf = bitbuf; s->bitcnt = bitcnt; return h->symbol[index + (code - first)]; }
        index += count; first += count; first <<= 1; code <<= 1;
    }
    s->bitbuf = bitbuf; s->bitcnt = bitcnt;
    return -1;                                  /* ran out of codes */
}

/* one table lookup on the next FASTBITS bits for codes that short (the bulk: literals and short lengths); longer codes,
 * and the last bits of the input, go the bit-by-bit way. The bits consumed are identical either way. */
static int32_t inf_decode(inf_state *s, const huffman *h)
{
    uint32_t e;
    while (s->bitcnt < FASTBITS) {
        if (s->in_pos == s->in_len) return inf_decode_slow(s, h);
        s->bitbuf |= (uint32_t)s->in[s->in_pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
    e = h->fast[s->bitbuf & ((1u << FASTBITS) - 1)];
    if (!e) return inf_decode_slow(s, h);
    s->bitbuf >>= e >> FASTBITS; s->bitcnt -= e >> FASTBITS;
    return (int32_t)(e & ((1u << FASTBITS) - 1));
}

/* count[] and symbol[] from the code lengths, plus the lookup table for the codes up to FASTBITS bits (canonical codes,
 * bit-reversed: deflate stores Huffman codes most significant bit first in a least-significant-first stream); returns 0
 * for a complete code, > 0 for an incomplete one (bits left over), < 0 when over-subscribed */
static int32_t inf_construct(huffman *h, const uint16_t *length, uint32_t n)
{
    uint16_t offs[MAXBITS + 1]; uint32_t symbol, len, i, code, first, idx; int32_t left;
    for (len = 0; len <= MAXBITS; len++) h->count[len] = 0;
    for (symbol = 0; symbol < n; symbol++) h->count[length[symbol]]++;
    for (i = 0; i < (1u << FASTBITS); i++) h->fast[i] = 0;
    if (h->count[0] == n) return 0;             /* no codes at all: inf_decode() will fail on use */
    left = 1;
    for (len = 1; len <= MAXBITS; len++) { left <<= 1; left -= h->count[len]; if (left < 0) return left; }
    offs[1] = 0;
    for (len = 1; len < MAXBITS; len++) offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    for (symbol = 0; symbol < n; symbol++) if (length[symbol]) h->symbol[offs[length[symbol]]++] = (uint16_t)symbol;
    /* the table: symbols of each length in canonical order get consecutive codes starting at `first` */
    first = 0; idx = 0;
    for (len = 1; len <= FASTBITS; len++) {
        for (i = 0; i < h->count[len]; i++, idx++) {
            uint32_t rev = 0, b, k;
            code = first + i;
            for (b = 0; b < len; b++) rev |= ((code >> b) & 1) << (len - 1 - b);
            for (k = rev; k < (1u << FASTBITS); k += 1u << len) h->fast[k] = (uint16_t)((len << FASTBITS) | h->symbol[idx]);
        }
        first = (first + h->count[len]) << 1;
    }
    return left;
}

static const uint16_t lbase[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint16_t lext[29]  = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t dbase[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint16_t dext[30]  = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

uint32_t wa_adler32_update(uint32_t adler, const uint8_t *p, uint32_t n)
{
    uint32_t a = adler & 0xffff, b = adler >> 16;
    while (n) {
        uint32_t k = n < 5552 ? n : 5552;                               /* NMAX: b stays below 2^32 */
        n -= k;
        while (k >= 4) { a += p[0]; b += a; a += p[1]; b += a; a += p[2]; b += a; a += p[3]; b += a; p += 4; k -= 4; }
        while (k--) { a += *p++; b += a; }
        a %= 65521u; b %= 65521u;
    }
    return (b << 16) | a;
}
uint32_t wa_adler32(const uint8_t *p, uint32_t n) { return wa_adler32_update(1, p, n); }

/* ---- output: flat buffer or window + sink -------------------------------------------------------------------- */
/* the window is full: hand the bytes the sink has not seen to it, wrap */
static int inf_flush(inf_state *s)
{
    uint32_t n = s->wpos - s->flushed;
    if (n) {
        s->adler = wa_adler32_update(s->adler, s->win + s->flushed, n);
        if (!s->sink(s->ctx, s->win + s->flushed, n)) return WA_INFLATE_ERR_SINK;
    }
    s->flushed = s->wpos;
    if (s->wpos == WA_INFLATE_WINDOW) { s->wpos = 0; s->flushed = 0; }
    return WA_INFLATE_OK;
}
static int inf_yield(inf_state *s)
{
    if (wa_inflate_yield && s->in_pos >= s->next_yield) { s->next_yield = s->in_pos + 2048; wa_inflate_yield(s->ctx, s->in_pos, s->in_len); }
    return 0;
}
/* the symbol loop: the whole state in locals (input pointer, bit buffer, output pointer) - the 68000 keeps them in
 * registers, where the struct-field version spent most of its time; the struct is written back before anything that
 * reads it (the slow decoder, a flush, the yield hook, the return). Window mode: o runs through win and wraps with a
 * flush; flat mode: o runs through out and stops at cap. */
#define IN_SYNC()  (s->in_pos = (uint32_t)(in - s->in), s->bitbuf = bitbuf, s->bitcnt = bitcnt)
#define IN_LOAD()  (in = s->in + s->in_pos, bitbuf = s->bitbuf, bitcnt = s->bitcnt)
#define OUT_SYNC() do { if (s->win) { s->wpos = (uint32_t)(o - base); s->total = total; } else s->len = (uint32_t)(o - base); } while (0)
#define FAST_SYM(h) do { \
        while (bitcnt < FASTBITS && in < in_end) { bitbuf |= (uint32_t)*in++ << bitcnt; bitcnt += 8; } \
        e = (h)->fast[bitbuf & ((1u << FASTBITS) - 1)]; \
        if (e && bitcnt >= FASTBITS) { bitbuf >>= e >> FASTBITS; bitcnt -= e >> FASTBITS; sym = (int32_t)(e & ((1u << FASTBITS) - 1)); } \
        else { IN_SYNC(); sym = inf_decode_slow(s, h); IN_LOAD(); if (sym < 0) { OUT_SYNC(); return s->err ? s->err : WA_INFLATE_ERR_DATA; } } \
    } while (0)
#define NEED_BITS(nb, v) do { \
        while (bitcnt < (nb)) { if (in == in_end) { IN_SYNC(); OUT_SYNC(); return WA_INFLATE_ERR_TRUNCATED; } bitbuf |= (uint32_t)*in++ << bitcnt; bitcnt += 8; } \
        (v) = bitbuf & ((1u << (nb)) - 1); bitbuf >>= (nb); bitcnt -= (nb); \
    } while (0)
static int inf_codes(inf_state *s, const huffman *lc, const huffman *dc)
{
    const uint8_t *in = s->in + s->in_pos, *in_end = s->in + s->in_len, *q;
    uint32_t bitbuf = s->bitbuf, bitcnt = s->bitcnt, e, total = s->total, next_yield = s->next_yield;
    uint8_t *base, *o, *o_end; int32_t sym; int r;
    if (s->win) { base = s->win; o = base + s->wpos; o_end = base + WA_INFLATE_WINDOW; }
    else { base = s->out; o = base + s->len; o_end = base + s->cap; }
    for (;;) {
        FAST_SYM(lc);
        if (sym < 256) {
            if (o == o_end) {                                           /* flat output full (the window never gets here full) */
                IN_SYNC(); OUT_SYNC(); return WA_INFLATE_ERR_OUTPUT;
            }
            *o++ = (uint8_t)sym; total++;
            if (o == o_end && s->win) { IN_SYNC(); OUT_SYNC(); if ((r = inf_flush(s)) != 0) return r; o = base; }
        } else if (sym == 256) {
            IN_SYNC(); OUT_SYNC(); s->next_yield = next_yield;
            return WA_INFLATE_OK;
        } else {
            uint32_t len, dist, v, n;
            sym -= 257;
            if (sym >= 29) { IN_SYNC(); OUT_SYNC(); return WA_INFLATE_ERR_DATA; }
            NEED_BITS(lext[sym], v); len = lbase[sym] + v;
            FAST_SYM(dc);
            if (sym >= 30) { IN_SYNC(); OUT_SYNC(); return WA_INFLATE_ERR_DATA; }
            NEED_BITS(dext[sym], v); dist = dbase[sym] + v;
            if (s->win) {
                uint32_t src;
                if (dist > total) { IN_SYNC(); OUT_SYNC(); return WA_INFLATE_ERR_DATA; }      /* too far back */
                src = ((uint32_t)(o - base) - dist) & (WA_INFLATE_WINDOW - 1);
                total += len;
                /* in runs up to the end of the window for destination and source; a forward byte copy repeats the
                 * pattern when the source overlaps the destination (dist < len), as deflate means it */
                while (len) {
                    n = len;
                    if (n > (uint32_t)(o_end - o)) n = (uint32_t)(o_end - o);
                    if (n > WA_INFLATE_WINDOW - src) n = WA_INFLATE_WINDOW - src;
                    q = base + src; len -= n; src += n;
                    if (src == WA_INFLATE_WINDOW) src = 0;
                    while (n--) *o++ = *q++;
                    if (o == o_end) { IN_SYNC(); OUT_SYNC(); if ((r = inf_flush(s)) != 0) return r; o = base; }
                }
            } else {
                if (dist > (uint32_t)(o - base)) { IN_SYNC(); OUT_SYNC(); return WA_INFLATE_ERR_DATA; }
                if (len > (uint32_t)(o_end - o)) { IN_SYNC(); OUT_SYNC(); return WA_INFLATE_ERR_OUTPUT; }
                q = o - dist; total += len;
                while (len--) *o++ = *q++;
            }
        }
        if (wa_inflate_yield && (uint32_t)(in - s->in) >= next_yield) {
            next_yield = (uint32_t)(in - s->in) + 2048;
            IN_SYNC(); OUT_SYNC(); s->next_yield = next_yield;
            wa_inflate_yield(s->ctx, s->in_pos, s->in_len);
        }
    }
}
#undef IN_SYNC
#undef IN_LOAD
#undef OUT_SYNC
#undef FAST_SYM
#undef NEED_BITS

static int inf_stored(inf_state *s)
{
    uint32_t len, nlen; int e;
    s->in_pos -= s->bitcnt >> 3;                                        /* whole bytes the decoders buffered ahead go back */
    s->bitbuf = 0; s->bitcnt = 0;                                       /* the rest of the current byte is dropped: byte boundary */
    if (s->in_len - s->in_pos < 4) return WA_INFLATE_ERR_TRUNCATED;
    len  = s->in[s->in_pos] | ((uint32_t)s->in[s->in_pos + 1] << 8);
    nlen = s->in[s->in_pos + 2] | ((uint32_t)s->in[s->in_pos + 3] << 8);
    s->in_pos += 4;
    if ((len ^ 0xffffu) != nlen) return WA_INFLATE_ERR_DATA;
    if (s->in_len - s->in_pos < len) return WA_INFLATE_ERR_TRUNCATED;
    if (!s->win && len > s->cap - s->len) return WA_INFLATE_ERR_OUTPUT;
    while (len) {                                                       /* in runs: to the end of the window, then a flush */
        uint32_t n = len, i; uint8_t *d;
        if (s->win) { if (n > WA_INFLATE_WINDOW - s->wpos) n = WA_INFLATE_WINDOW - s->wpos; d = s->win + s->wpos; s->wpos += n; s->total += n; }
        else { d = s->out + s->len; s->len += n; }
        for (i = 0; i < n; i++) d[i] = s->in[s->in_pos + i];
        s->in_pos += n; len -= n;
        if (s->win && s->wpos == WA_INFLATE_WINDOW && (e = inf_flush(s)) != 0) return e;
    }
    inf_yield(s);
    return WA_INFLATE_OK;
}

static int inf_fixed(inf_state *s)
{
    static int built;
    if (!built) {
        uint32_t symbol;
        for (symbol = 0; symbol < 144; symbol++) lengths[symbol] = 8;
        for (; symbol < 256; symbol++) lengths[symbol] = 9;
        for (; symbol < 280; symbol++) lengths[symbol] = 7;
        for (; symbol < FIXLCODES; symbol++) lengths[symbol] = 8;
        inf_construct(&fixlen, lengths, FIXLCODES);
        for (symbol = 0; symbol < MAXDCODES; symbol++) lengths[symbol] = 5;
        inf_construct(&fixdist, lengths, MAXDCODES);                        /* incomplete (30 of 32): fine, puff does the same */
        built = 1;
    }
    return inf_codes(s, &fixlen, &fixdist);
}

static int inf_dynamic(inf_state *s)
{
    static const uint16_t order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    uint32_t nlen, ndist, ncode, index; int32_t err;

    nlen  = inf_bits(s, 5) + 257;
    ndist = inf_bits(s, 5) + 1;
    ncode = inf_bits(s, 4) + 4;
    if (s->err) return s->err;
    if (nlen > MAXLCODES || ndist > MAXDCODES) return WA_INFLATE_ERR_DATA;

    for (index = 0; index < ncode; index++) { lengths[order[index]] = (uint16_t)inf_bits(s, 3); if (s->err) return s->err; }
    for (; index < 19; index++) lengths[order[index]] = 0;
    err = inf_construct(&lencode, lengths, 19);
    if (err != 0) return WA_INFLATE_ERR_DATA;                           /* the code length code must be complete */

    index = 0;
    while (index < nlen + ndist) {
        int32_t symbol = inf_decode(s, &lencode); uint32_t len = 0, rep;
        if (symbol < 0) return s->err ? s->err : WA_INFLATE_ERR_DATA;
        if (symbol < 16) { lengths[index++] = (uint16_t)symbol; continue; }
        if (symbol == 16) { if (index == 0) return WA_INFLATE_ERR_DATA; len = lengths[index - 1]; rep = 3 + inf_bits(s, 2); }
        else if (symbol == 17) rep = 3 + inf_bits(s, 3);
        else rep = 11 + inf_bits(s, 7);
        if (s->err) return s->err;
        if (index + rep > nlen + ndist) return WA_INFLATE_ERR_DATA;
        while (rep--) lengths[index++] = (uint16_t)len;
    }
    if (lengths[256] == 0) return WA_INFLATE_ERR_DATA;                  /* no end-of-block code */

    err = inf_construct(&lencode, lengths, nlen);
    if (err && (err < 0 || nlen != (uint32_t)lencode.count[0] + lencode.count[1])) return WA_INFLATE_ERR_DATA;
    err = inf_construct(&distcode, lengths + nlen, ndist);
    if (err && (err < 0 || ndist != (uint32_t)distcode.count[0] + distcode.count[1])) return WA_INFLATE_ERR_DATA;
    return inf_codes(s, &lencode, &distcode);
}

/* the zlib wrapper and the block loop; the output mode is set up by the caller */
static int inf_run(inf_state *s, const uint8_t *in, uint32_t in_len, uint32_t *out_len)
{
    uint32_t cmf, flg, last, type, adler; int err;
    *out_len = 0;
    if (in_len < 2 + 4) return WA_INFLATE_ERR_TRUNCATED;
    cmf = in[0]; flg = in[1];
    if ((cmf & 0x0f) != 8 || (cmf >> 4) > 7 || ((cmf << 8) | flg) % 31u != 0 || (flg & 0x20)) return WA_INFLATE_ERR_HEADER;
    s->in = in; s->in_len = in_len - 4; s->in_pos = 2;                  /* the last 4 bytes are the Adler-32 */
    s->bitbuf = 0; s->bitcnt = 0; s->err = 0; s->next_yield = 0;
    do {
        last = inf_bits(s, 1); type = inf_bits(s, 2);
        if (s->err) return s->err;
        if (type == 0) err = inf_stored(s);
        else if (type == 1) err = inf_fixed(s);
        else if (type == 2) err = inf_dynamic(s);
        else err = WA_INFLATE_ERR_DATA;
        if (err) { *out_len = s->win ? s->total : s->len; return err; }
    } while (!last);
    if (s->win) { if ((err = inf_flush(s)) != 0) { *out_len = s->total; return err; } *out_len = s->total; }
    else { s->adler = wa_adler32(s->out, s->len); *out_len = s->len; }
    adler = ((uint32_t)in[in_len - 4] << 24) | ((uint32_t)in[in_len - 3] << 16) | ((uint32_t)in[in_len - 2] << 8) | in[in_len - 1];
    if (adler != s->adler) return WA_INFLATE_ERR_CHECKSUM;
    return WA_INFLATE_OK;
}

int wa_inflate(const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
    inf_state s;
    s.out = out; s.cap = cap; s.len = 0; s.win = 0; s.wpos = s.flushed = s.total = 0; s.sink = 0; s.ctx = 0; s.adler = 1;
    return inf_run(&s, in, in_len, out_len);
}

int wa_inflate_stream(const uint8_t *in, uint32_t in_len, uint8_t *window, wa_inflate_sink sink, void *ctx, uint32_t *out_len)
{
    inf_state s;
    s.out = 0; s.cap = 0; s.len = 0; s.win = window; s.wpos = s.flushed = s.total = 0; s.sink = sink; s.ctx = ctx; s.adler = 1;
    return inf_run(&s, in, in_len, out_len);
}

const char *wa_inflate_errstr(int e)
{
    switch (e) {
    case WA_INFLATE_OK: return "ok";
    case WA_INFLATE_ERR_HEADER: return "not a zlib stream";
    case WA_INFLATE_ERR_DATA: return "invalid deflate data";
    case WA_INFLATE_ERR_TRUNCATED: return "truncated";
    case WA_INFLATE_ERR_OUTPUT: return "output buffer too small";
    case WA_INFLATE_ERR_CHECKSUM: return "Adler-32 mismatch";
    case WA_INFLATE_ERR_SINK: return "the consumer stopped";
    default: return "?";
    }
}
