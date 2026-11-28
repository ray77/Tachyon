/*
 * Tachyon - the phone's history bootstrap on the A500, offline: make amiga-histsync / make run-histsync.
 *
 * Reads DH0:histsync.bin (tests/vectors/histsync_bootstrap.bin: the zlib payload of a HistorySyncNotification,
 * 48 conversations, 144 KB packed, 555 KB raw) into Chip RAM - the probe has it there too, inside the WebSocket
 * message buffer - and runs the client's own chain on it: wa_inflate_stream (32 KiB window) feeding the streaming
 * parser (proto/histsync.c) which keeps the 32 newest chats with 5 texts each, the file image (proto/histfile.c)
 * written to SYS:tachyon.history as the probe does it (.tmp, delete, rename), the result fed into the chat
 * interface (ui/gui.c), then the file read back into a fresh chat list the way the probe loads it at start.
 * The decryption that precedes all this live (HMAC-SHA256 over the 144 KB, AES-256-CBC in place) is timed on
 * the same buffer with a dummy key at the end. Every phase is timed with DateStamp ticks (20 ms), memory from
 * AvailMem before and after; SYS:result.txt holds the lines, SYS:done is created last for tools/run-fsuae.sh.
 * Target (docs/SIGNAL.md 7): the whole bootstrap under 60 s.
 */
#include <exec/types.h>
#include <exec/execbase.h>
#include <exec/memory.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include "../../ui/screen.h"
#include "../../ui/gui.h"
#include "../../proto/inflate.h"
#include "../../proto/histsync.h"
#include "../../proto/histfile.h"
#include "../../crypto/ref/sha256.h"
#include "../../crypto/ref/aes.h"
#include "../../crypto/ref/yield.h"

struct ExecBase *SysBase;
struct DosLibrary *DOSBase;

static BPTR con, logfile;
static int fails;
static UBYTE arena[48 * 1024];                      /* BSS: Fast RAM, the probe's GUI arena size */

#define PACKED_CAP   200000UL                       /* the packed payload (Chip, like the probe's message buffer) */
#define RELOAD_CAP   (HF_ALL_MAX + 4096)
#define HISTORY_FILE "SYS:tachyon.history"
#define HISTORY_TMP  "SYS:tachyon.history.tmp"

static int dslen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void out(const char *s)
{
    int n = dslen(s);
    if (con) Write(con, (APTR)s, n);
    if (logfile) Write(logfile, (APTR)s, n);
}
static void out_dec(ULONG u) { char b[12]; int i = 11; b[i] = 0; do { b[--i] = (char)('0' + u % 10); u /= 10; } while (u); out(b + i); }
static void out_frac(ULONG tenths) { out_dec(tenths / 10); out("."); out_dec(tenths % 10); }
static void out_n(const char *s, ULONG n) { int i; for (i = 0; i < (int)n && s[i]; i++) ; if (con) Write(con, (APTR)s, i); if (logfile) Write(logfile, (APTR)s, i); }

static ULONG ticks_now(void)
{
    struct DateStamp ds;
    DateStamp(&ds);
    return (ULONG)ds.ds_Days * (24UL * 60UL * 60UL * 50UL) + (ULONG)ds.ds_Minute * (60UL * 50UL) + (ULONG)ds.ds_Tick;
}
static void step(int ok, const char *what) { out(ok ? "ok:   " : "FAIL: "); out(what); out("\n"); if (!ok) fails++; }
/* "time: <name>: T ms (U KB/s)" for bytes processed */
static void timing(const char *name, ULONG t0, ULONG t1, ULONG bytes)
{
    ULONG ms = (t1 - t0) * 20;
    out("time: "); out(name); out(": "); out_dec(ms); out(" ms");
    if (bytes && ms) { out(" ("); out_dec((bytes * 10UL / ms * 1000UL) / 10240UL); out(" KB/s)"); }
    out("\n");
}
static void mem_line(const char *when, ULONG chip0, ULONG fast0)
{
    out("mem: "); out(when); out(": chip "); out_dec(AvailMem(MEMF_CHIP)); out(" (-"); out_dec(chip0 - AvailMem(MEMF_CHIP));
    out("), fast "); out_dec(AvailMem(MEMF_FAST)); out(" (-"); out_dec(fast0 - AvailMem(MEMF_FAST)); out(")\n");
}

/* the progress hook the probe installs while a bootstrap inflates: GUI status every 5 %, a redraw; here it counts too */
static ULONG yields, last_pct;
static void progress(void *ctx, uint32_t done, uint32_t total)
{
    uint32_t pct = total ? (uint32_t)((done / 64UL) * 100UL / (total / 64UL + 1UL)) : 0; char l[24]; (void)ctx;
    yields++;
    if (pct / 5 != last_pct / 5) {
        last_pct = pct;
        l[0] = 'V'; l[1] = 'e'; l[2] = 'r'; l[3] = 'l'; l[4] = 'a'; l[5] = 'u'; l[6] = 'f'; l[7] = ' ';
        l[8] = (char)('0' + pct / 10); l[9] = (char)('0' + pct % 10); l[10] = ' '; l[11] = '%'; l[12] = 0;
        if (pct < 10) { l[8] = l[9]; l[9] = ' '; }
        gui_set_connection(GUI_CONN_ONLINE, l);
        gui_redraw_dirty();
    }
}
static ULONG crypto_ticks;
static void crypto_tick(void *ctx) { (void)ctx; crypto_ticks++; }

/* sink that only counts: inflate alone, for the split of the combined time */
static ULONG sink_bytes;
static int count_sink(void *ctx, const uint8_t *p, uint32_t n) { (void)ctx; (void)p; sink_bytes += n; return 1; }

/* the GUI feed, as bench/wa_probe_amiga.c does it */
static int chat_idx[HS_MAX_CHATS + 32];
static ULONG fed_chats, fed_msgs, newest_ts; static int newest_chat = -1;
static int gui_chat_for(const char *jid, const char *name)
{
    int c = gui_find_chat(jid); char user[GUI_JID_MAX]; int i;
    if (c >= 0) return c;
    for (i = 0; jid[i] && jid[i] != '@' && i + 1 < (int)sizeof user; i++) user[i] = jid[i];
    user[i] = 0;
    return gui_add_chat(jid, name[0] ? name : user);
}
static void feed_result(const hs_result *r)
{
    uint32_t i, k;
    fed_chats = fed_msgs = 0; newest_ts = 0; newest_chat = -1;
    for (i = 0; i < r->n_chats && i < HS_MAX_CHATS; i++) {
        const hs_chat *c = &r->chat[i]; int g = gui_chat_for(c->jid, c->name);
        chat_idx[i] = g;
        if (g < 0) continue;
        fed_chats++;
        if (c->last_ts >= newest_ts) { newest_ts = c->last_ts; newest_chat = g; }
        for (k = 0; k < c->n; k++) if (gui_add_message(g, c->m[k].from_me, c->m[k].ts, c->m[k].text, c->m[k].len, GUI_ST_READ)) fed_msgs++;
    }
}
static int cb_chat(void *ctx, uint32_t idx, const char *jid, const char *alt, const char *name, uint32_t ts, int grp, int arch, int src)
{
    (void)ctx; (void)alt; (void)grp; (void)arch; (void)src;
    if (idx >= sizeof chat_idx / sizeof chat_idx[0]) return 0;
    chat_idx[idx] = gui_chat_for(jid, name);
    if (chat_idx[idx] >= 0) { fed_chats++; if (ts >= newest_ts) { newest_ts = ts; newest_chat = chat_idx[idx]; } }
    return 1;
}
static int cb_msg(void *ctx, uint32_t idx, uint32_t ts, int from_me, int kind, const char *text, uint32_t len)
{
    (void)ctx; (void)kind;
    if (idx >= sizeof chat_idx / sizeof chat_idx[0] || chat_idx[idx] < 0) return 1;
    if (gui_add_message(chat_idx[idx], from_me, ts, text, (int)len, GUI_ST_READ)) fed_msgs++;
    return 1;
}
static void settle(ULONG n)                             /* history is read: clear the unread marks, show the newest chat */
{
    ULONG i;
    for (i = 0; i < n && i < sizeof chat_idx / sizeof chat_idx[0]; i++) if (chat_idx[i] >= 0) gui_select_chat(chat_idx[i]);
    if (newest_chat >= 0) gui_select_chat(newest_chat);
}

static LONG read_file(const char *name, uint8_t *buf, LONG cap)
{
    BPTR f = Open((STRPTR)name, MODE_OLDFILE); LONG n;
    if (!f) return -1;
    n = Read(f, buf, cap);
    Close(f);
    return n;
}

int main(void)
{
    ULONG t0, t1, t_start, chip0, fast0, n, raw = 0, hf_len = 0, kept = 0, i, dec_bytes;
    LONG rc, len, back;
    uint8_t *packed = 0, *window = 0, *img = 0; hs_parser *parser = 0; hs_result *result = 0;
    hf_reader rd; BPTR f, done; int k; LONG key;
    hmac_sha256_ctx hm; aes_key ak; uint8_t mac[32], dummy[32], iv[16];
    static const ULONG raw_expected = 0x878a3UL;      /* hist_raw_len in tests/vectors/histsync_vectors.txt */

    SysBase = *(struct ExecBase **)4L;
    DOSBase = (struct DosLibrary *)OpenLibrary((STRPTR)"dos.library", 0);
    if (!DOSBase) return 20;
    con = Output();
    logfile = Open((STRPTR)"SYS:result.txt", MODE_NEWFILE);
    t_start = ticks_now();
    out("Tachyon history bootstrap demo: DH0:histsync.bin -> inflate -> parser -> SYS:tachyon.history -> chat list, Kickstart 1.3\n");
    chip0 = AvailMem(MEMF_CHIP); fast0 = AvailMem(MEMF_FAST);
    out("mem: at start: chip "); out_dec(chip0); out(", fast "); out_dec(fast0); out("\n");

    /* 1. the packed payload into Chip RAM */
    packed = (uint8_t *)AllocMem(PACKED_CAP, MEMF_CHIP);
    step(packed != 0, "200000 bytes Chip RAM for the packed payload (the probe: inside its WebSocket buffer)");
    if (!packed) goto end;
    t0 = ticks_now();
    len = read_file("DH0:histsync.bin", packed, PACKED_CAP);
    t1 = ticks_now();
    step(len > 0, "DH0:histsync.bin read");
    if (len <= 0) { out("RESULT: FAIL (no DH0:histsync.bin)\n"); goto end; }
    n = (ULONG)len;
    out("info: packed payload "); out_dec(n); out(" bytes\n");
    timing("read DH0:histsync.bin", t0, t1, n);

    /* 2. the screen and the chat list, as the probe has them when the bootstrap arrives */
    rc = scr_open();
    step(rc == 0, "scr_open");
    if (rc) { out("RESULT: FAIL (scr_open)\n"); goto end; }
    rc = gui_init(arena, sizeof arena);
    step(rc == 0, "gui_init (48 KiB arena)");
    gui_set_tz(3600);
    gui_set_time(1795780800UL + 86400UL * 2);
    gui_set_connection(GUI_CONN_ONLINE, "Verlauf: entschl\xC3\xBCsseln ...");
    gui_redraw_all();
    mem_line("screen and chat list open", chip0, fast0);

    /* 3. the bootstrap buffers the core asks the glue for (hist_alloc: window, parser, result) */
    window = (uint8_t *)AllocMem(WA_INFLATE_WINDOW, MEMF_ANY | MEMF_CLEAR);
    parser = (hs_parser *)AllocMem(sizeof *parser, MEMF_ANY | MEMF_CLEAR);
    result = (hs_result *)AllocMem(sizeof *result, MEMF_ANY | MEMF_CLEAR);
    step(window && parser && result, "bootstrap buffers (window + parser + result)");
    out("info: bootstrap buffers: window "); out_dec(WA_INFLATE_WINDOW); out(" + parser "); out_dec(sizeof *parser); out(" + result "); out_dec(sizeof *result);
    out(" = "); out_dec(WA_INFLATE_WINDOW + sizeof *parser + sizeof *result); out(" bytes\n");
    if (!window || !parser || !result) goto end;
    mem_line("bootstrap buffers allocated", chip0, fast0);

    /* 4. inflate + parse in one pass: the live path */
    hs_init(parser, result);
    wa_inflate_yield = progress; yields = 0; last_pct = 0;
    t0 = ticks_now();
    rc = wa_inflate_stream(packed, n, window, hs_sink, parser, &raw);
    if (rc == 0) rc = hs_finish(parser) ? 0 : parser->error;         /* hs_finish: 1 ok, 0 with the error in the parser */
    t1 = ticks_now();
    wa_inflate_yield = 0;
    step(rc == 0, "inflate + parse (Adler-32 checked, parser finished)");
    if (rc) { out("info: parser error "); out(hs_errstr(parser->error)); out(" / inflate rc "); out_dec((ULONG)(LONG)rc); out("\n"); }
    step(raw == raw_expected, "raw length 555171 bytes");
    step(result->n_chats == HS_MAX_CHATS, "32 chats kept");
    for (i = 0; i < result->n_chats; i++) kept += result->chat[i].n;
    out("info: conversations "); out_dec(result->conversations_seen); out(", messages seen "); out_dec(result->messages_seen);
    out(", chats kept "); out_dec(result->n_chats); out(" with "); out_dec(kept); out(" messages, pushnames "); out_dec(result->pushnames_seen);
    out(" ("); out_dec(result->pushnames_used); out(" used), yields "); out_dec(yields); out("\n");
    timing("inflate + parse (144 KB packed -> 555 KB raw -> 32 chats)", t0, t1, raw);
    out("info: newest chat: "); out(result->chat[result->n_chats ? result->n_chats - 1 : 0].name); out(" / ");
    out(result->chat[result->n_chats ? result->n_chats - 1 : 0].jid[0] == '1' ? "group or number" : "number"); out("\n");

    /* 5. inflate alone (counting sink) for the split */
    wa_inflate_yield = 0; sink_bytes = 0;
    t0 = ticks_now();
    rc = wa_inflate_stream(packed, n, window, count_sink, 0, &raw);
    t1 = ticks_now();
    step(rc == 0 && sink_bytes == raw_expected, "inflate alone reproduces the raw length");
    timing("inflate alone (counting sink)", t0, t1, raw);

    /* 6. the file: image, .tmp, delete, rename */
    img = (uint8_t *)AllocMem(HF_ALL_MAX, MEMF_ANY);
    step(img != 0, "file image buffer (HF_ALL_MAX)");
    if (!img) goto end;
    t0 = ticks_now();
    hf_len = hf_write_all(img, HF_ALL_MAX, result);
    f = Open((STRPTR)HISTORY_TMP, MODE_NEWFILE);
    rc = -1;
    if (f) { rc = Write(f, img, hf_len) == (LONG)hf_len ? 0 : -2; Close(f); }
    if (rc == 0) { DeleteFile((STRPTR)HISTORY_FILE); rc = Rename((STRPTR)HISTORY_TMP, (STRPTR)HISTORY_FILE) ? 0 : -3; }
    t1 = ticks_now();
    step(hf_len > 0 && rc == 0, "SYS:tachyon.history written (.tmp, delete, rename)");
    out("info: history file "); out_dec(hf_len); out(" bytes\n");
    timing("file image + write + rename", t0, t1, hf_len);

    /* 7. the result into the chat list (what on_history does), then the paint */
    t0 = ticks_now();
    feed_result(result);
    settle(result->n_chats);
    t1 = ticks_now();
    step(fed_chats == result->n_chats && fed_msgs == kept, "result fed into the chat list");
    out("info: chat list: "); out_dec((ULONG)gui_chat_count()); out(" chats, "); out_dec(fed_msgs); out(" messages\n");
    timing("result -> chat list (gui_add_chat/gui_add_message x37)", t0, t1, 0);
    gui_set_connection(GUI_CONN_ONLINE, "Verlauf geladen");
    t0 = ticks_now();
    gui_redraw_all();
    t1 = ticks_now();
    timing("full paint with the newest chat open", t0, t1, 0);
    mem_line("after the feed", chip0, fast0);

    /* 8. the way the probe starts: read the file back into a fresh chat list */
    FreeMem(window, WA_INFLATE_WINDOW); window = 0; FreeMem(parser, sizeof *parser); parser = 0;
    rc = gui_init(arena, sizeof arena);                              /* a fresh chat list */
    step(rc == 0, "gui_init again (fresh chat list for the reload)");
    t0 = ticks_now();
    back = read_file(HISTORY_FILE, img, HF_ALL_MAX);
    fed_chats = fed_msgs = 0; newest_ts = 0; newest_chat = -1;
    rd.ctx = 0; rd.chat = cb_chat; rd.msg = cb_msg;
    rc = back > 0 ? hf_read(img, (uint32_t)back, &rd) : -1;
    settle(fed_chats);
    t1 = ticks_now();
    step(back == (LONG)hf_len && rc > 0, "SYS:tachyon.history read back");
    step(fed_chats == result->n_chats && fed_msgs == kept, "reload gives the same chats and messages");
    out("info: reload: "); out_dec((ULONG)rc); out(" records, "); out_dec(fed_chats); out(" chats, "); out_dec(fed_msgs); out(" messages, unread total ");
    { ULONG unread = 0; for (k = 0; k < gui_chat_count(); k++) unread += (ULONG)gui_chat_unread(k); out_dec(unread); }
    out("\n");
    timing("load SYS:tachyon.history into the chat list (the start path)", t0, t1, (ULONG)back);
    gui_set_connection(GUI_CONN_ONLINE, "Verlauf geladen (aus SYS:tachyon.history)");
    gui_redraw_all();

    /* 9. the decryption the live path runs first, on the same buffer with a dummy key: HMAC over the whole body, CBC in place */
    for (i = 0; i < 32; i++) dummy[i] = (uint8_t)(i * 7 + 1);
    for (i = 0; i < 16; i++) iv[i] = (uint8_t)(i * 13 + 5);
    dec_bytes = n & ~15UL;
    crypto_yield_hook = crypto_tick; crypto_ticks = 0;
    t0 = ticks_now();
    hmac_sha256_init(&hm, dummy, 32);
    for (i = 0; i < n; i += 4096) { ULONG c = n - i < 4096 ? n - i : 4096; hmac_sha256_update(&hm, packed + i, c); CRYPTO_YIELD(); }
    hmac_sha256_final(&hm, mac);
    t1 = ticks_now();
    timing("HMAC-SHA256 over the packed body (the MAC check)", t0, t1, n);
    t0 = ticks_now();
    aes_set_key(&ak, dummy, 256);
    for (i = 0; i < dec_bytes; i += 1024) {
        ULONG c = dec_bytes - i < 1024 ? dec_bytes - i : 1024; uint8_t next[16]; int j;
        for (j = 0; j < 16; j++) next[j] = packed[i + c - 16 + j];
        aes_cbc_decrypt(&ak, iv, packed + i, c, packed + i);
        for (j = 0; j < 16; j++) iv[j] = next[j];
        CRYPTO_YIELD();
    }
    t1 = ticks_now();
    timing("AES-256-CBC in place over the body (the decryption)", t0, t1, dec_bytes);
    crypto_yield_hook = 0;
    out("info: mac[0..3] "); out_dec(mac[0]); out(" "); out_dec(mac[1]); out(" "); out_dec(mac[2]); out(" "); out_dec(mac[3]); out(" (dummy key, keeps the work honest)\n");

    /* 10. show the screen for 5 s, keys pumped (Esc Esc quits earlier) */
    for (k = 0; k < 50; k++) { key = scr_wait_key(5); if (gui_pump(key) == GUI_ACT_QUIT) break; gui_redraw_dirty(); }

    mem_line("at the end, before freeing", chip0, fast0);
    scr_close();
    out("info: total "); out_dec((ticks_now() - t_start) * 20); out(" ms\n");
    out(fails ? "RESULT: FAIL " : "RESULT: PASS "); out_dec((ULONG)fails); out(" failed step(s)\n");
end:
    if (img) FreeMem(img, HF_ALL_MAX);
    if (result) FreeMem(result, sizeof *result);
    if (parser) FreeMem(parser, sizeof *parser);
    if (window) FreeMem(window, WA_INFLATE_WINDOW);
    if (packed) FreeMem(packed, PACKED_CAP);
    if (logfile) Close(logfile);
    done = Open((STRPTR)"SYS:done", MODE_NEWFILE);
    if (done) Close(done);
    CloseLibrary((struct Library *)DOSBase);
    return fails ? 5 : 0;
}
