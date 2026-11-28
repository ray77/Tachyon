/*
 * Tachyon - the local store (proto/store.c, docs/STORE.md) on Kickstart 1.3, offline: make amiga-store / make run-store.
 *
 * Three "starts" in one run against SYS:tachyon.chats and SYS:tachyon.msgs (deleted first): the first creates 12 chats
 * with names and 40 messages and flushes; the second opens the store, loads the tails into the chat interface (ui/gui.c),
 * appends 10 messages, changes 3 statuses and flushes; the third opens and loads again and checks the counts. Every
 * dos.library operation of the io goes through Open/Seek/Read/Write/Close per call, as the glue would do it; the times
 * (DateStamp ticks, 20 ms) answer how much an idle flush costs on the A500. SYS:result.txt, SYS:done as usual.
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
#include "../../proto/store.h"

struct ExecBase *SysBase;
struct DosLibrary *DOSBase;

static BPTR con, logfile;
static int fails;
static UBYTE arena[48 * 1024];
static store S;                                     /* 11.8 KB, BSS (Fast RAM) */
static UBYTE scratch[16384];

static int dslen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { int n = dslen(s); if (con) Write(con, (APTR)s, n); if (logfile) Write(logfile, (APTR)s, n); }
static void out_dec(ULONG u) { char b[12]; int i = 11; b[i] = 0; do { b[--i] = (char)('0' + u % 10); u /= 10; } while (u); out(b + i); }
static ULONG ticks_now(void) { struct DateStamp ds; DateStamp(&ds); return (ULONG)ds.ds_Days * (24UL * 60UL * 60UL * 50UL) + (ULONG)ds.ds_Minute * (60UL * 50UL) + (ULONG)ds.ds_Tick; }
static void step(int ok, const char *what) { out(ok ? "ok:   " : "FAIL: "); out(what); out("\n"); if (!ok) fails++; }
static void timing(const char *name, ULONG t0, ULONG t1) { out("time: "); out(name); out(": "); out_dec((t1 - t0) * 20); out(" ms\n"); }

/* ---- dos.library io: one Open/Close per call ---------------------------------------------------------------- */
static const char *fname(int file) { return file == STORE_FILE_CHATS ? "SYS:tachyon.chats" : "SYS:tachyon.msgs"; }
static ULONG io_calls;
static int32_t io_size(void *ctx, int file)
{
    BPTR f = Open((STRPTR)fname(file), MODE_OLDFILE); LONG n; (void)ctx; io_calls++;
    if (!f) return -1;
    Seek(f, 0, OFFSET_END); n = Seek(f, 0, OFFSET_BEGINNING); Close(f);
    return n;
}
static int32_t io_read(void *ctx, int file, uint32_t off, void *buf, uint32_t n)
{
    BPTR f = Open((STRPTR)fname(file), MODE_OLDFILE); LONG got; (void)ctx; io_calls++;
    if (!f) return -1;
    if (Seek(f, (LONG)off, OFFSET_BEGINNING) < 0) { Close(f); return -1; }
    got = Read(f, buf, (LONG)n); Close(f);
    return got;
}
static int io_append(void *ctx, int file, const void *buf, uint32_t n)
{
    BPTR f = Open((STRPTR)fname(file), MODE_READWRITE); LONG w; (void)ctx; io_calls++;
    if (!f) f = Open((STRPTR)fname(file), MODE_NEWFILE);
    if (!f) return -1;
    Seek(f, 0, OFFSET_END); w = Write(f, (APTR)buf, (LONG)n); Close(f);
    return w == (LONG)n ? 0 : -1;
}
static int io_replace(void *ctx, int file, const void *buf, uint32_t n)
{
    const char *tmp = file == STORE_FILE_CHATS ? "SYS:tachyon.chats.tmp" : "SYS:tachyon.msgs.tmp";
    BPTR f = Open((STRPTR)tmp, MODE_NEWFILE); LONG w; (void)ctx; io_calls++;
    if (!f) return -1;
    w = Write(f, (APTR)buf, (LONG)n); Close(f);
    if (w != (LONG)n) return -1;
    DeleteFile((STRPTR)fname(file));
    return Rename((STRPTR)tmp, (STRPTR)fname(file)) ? 0 : -1;
}
static const store_io io = { 0, io_size, io_read, io_append, io_replace };

/* ---- the chat list feed ------------------------------------------------------------------------------------ */
static int gui_of[STORE_CHATS_MAX];
static ULONG fed;
static void chats_to_gui(void)
{
    int c; char jid[64];
    for (c = 0; c < STORE_CHATS_MAX; c++) {
        gui_of[c] = -1;
        if (!S.chat[c].used || !store_chat_jid(&S, c, jid, sizeof jid)) continue;
        gui_of[c] = gui_find_chat(jid);
        if (gui_of[c] < 0) gui_of[c] = gui_add_chat(jid, S.chat[c].name[0] ? S.chat[c].name : S.chat[c].user[0] ? S.chat[c].user : S.chat[c].lid);
    }
}
static int to_gui(void *ctx, int chat, uint32_t ref, int from_me, uint32_t ts, int status, int source, int kind, const char *text, uint32_t len)
{
    (void)ctx; (void)ref; (void)source; (void)kind;
    if (gui_of[chat] >= 0 && gui_add_message(gui_of[chat], from_me, ts, text, (int)len, status)) fed++;
    return 1;
}
static void settle(void) { int c; for (c = 0; c < STORE_CHATS_MAX; c++) if (gui_of[c] >= 0) gui_select_chat(gui_of[c]); }

static const char *names[12] = { "Anna M\xC3\xBCller", "J\xC3\xB6rg", "Amiga-Stammtisch", "Papa", "Werkstatt Fr\xC3\xB6" "bel", "Sabine", "Thomas", "Mama", "Zahnarzt", "Nachbarn", "Verein", "Du" };
static const char *lines[8] = { "Hallo! Bist du da?", "Ja, der Amiga l\xC3\xA4uft.", "Kommst du Samstag?", "Klar, ich bringe den A500 mit.", "Super \xF0\x9F\x98\x80", "Bis dann!", "Noch eine Nachricht mit \xC3\x84\xC3\x96\xC3\x9C.", "Letzte Zeile." };
#define BASE 1795780800UL

int main(void)
{
    ULONG t0, t1, t_start, chip0, fast0, calls0, n = 0; LONG rc; int i, k, c; uint32_t ref, refs[3]; int rchat[3];
    BPTR done; char user[24];

    SysBase = *(struct ExecBase **)4L;
    DOSBase = (struct DosLibrary *)OpenLibrary((STRPTR)"dos.library", 0);
    if (!DOSBase) return 20;
    con = Output();
    logfile = Open((STRPTR)"SYS:result.txt", MODE_NEWFILE);
    t_start = ticks_now();
    out("Tachyon store demo: SYS:tachyon.chats + SYS:tachyon.msgs over three starts, Kickstart 1.3\n");
    chip0 = AvailMem(MEMF_CHIP); fast0 = AvailMem(MEMF_FAST);
    DeleteFile((STRPTR)"SYS:tachyon.chats"); DeleteFile((STRPTR)"SYS:tachyon.msgs");
    out("info: store in memory "); out_dec(sizeof S); out(" bytes, scratch "); out_dec(sizeof scratch); out(" bytes\n");

    rc = scr_open(); step(rc == 0, "scr_open"); if (rc) goto end;
    rc = gui_init(arena, sizeof arena); step(rc == 0, "gui_init");
    gui_set_tz(3600); gui_set_time(BASE + 86400UL);
    gui_set_connection(GUI_CONN_OFFLINE, "OFFLINE-DEMO Store: Testdaten, kein WhatsApp");
    gui_redraw_all();

    /* ---- start 1: nothing on disk ---- */
    t0 = ticks_now(); rc = store_open(&S, &io); t1 = ticks_now();
    step(rc == 0 && S.n == 0, "start 1: store_open on an empty SYS:");
    timing("store_open (no files)", t0, t1);
    t0 = ticks_now();
    for (i = 0; i < 12; i++) {
        user[0] = '4'; user[1] = '9'; user[2] = '1'; user[3] = '7'; user[4] = '0'; user[5] = (char)('0' + i); for (k = 6; k < 13; k++) user[k] = (char)('0' + ((ULONG)i * 7 + (ULONG)k) % 10); user[13] = 0;
        c = store_chat_get(&S, user, "", i == 2 || i == 10);
        store_chat_name(&S, c, names[i], STORE_NAME_PUSH);
    }
    for (i = 0; i < 40; i++) {
        c = (int)((ULONG)i % 12);
        store_add(&S, c, i & 1, BASE + (ULONG)i * 300, (i & 1) ? STORE_ST_DELIVERED : STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, lines[i & 7], (uint32_t)dslen(lines[i & 7]), &ref);
    }
    t1 = ticks_now();
    step(S.n == 12 && S.appended == 40 && S.buf_len > 0, "start 1: 12 chats, 40 messages in memory");
    timing("12 x store_chat_get+name, 40 x store_add (memory only)", t0, t1);
    calls0 = io_calls; t0 = ticks_now(); rc = store_flush(&S); t1 = ticks_now();
    step(rc == 0 && !store_dirty(&S), "start 1: store_flush");
    timing("store_flush: 40 appends in one Write + chats file (2 io calls)", t0, t1);
    out("info: log "); out_dec(S.log_len); out(" bytes, chats file "); out_dec(STORE_HDR_SIZE + 12 * STORE_REC_SIZE + 4); out(" bytes, io calls "); out_dec(io_calls - calls0); out("\n");

    /* ---- start 2: open, load into the GUI, append, flush ---- */
    gui_init(arena, sizeof arena);
    calls0 = io_calls; t0 = ticks_now();
    rc = store_open(&S, &io);
    chats_to_gui();
    fed = 0; n = (ULONG)store_load_tail(&S, scratch, sizeof scratch, to_gui, 0);
    settle();
    t1 = ticks_now();
    step(rc == 12 && n == 40 && fed == 40 && S.seeks == 0 && gui_chat_count() == 12, "start 2: 12 chats and 40 messages loaded into the chat list, no seeks");
    timing("store_open + chats_to_gui + store_load_tail (3 io calls) + unread cleared", t0, t1);
    out("info: io calls "); out_dec(io_calls - calls0); out(", loaded "); out_dec(n); out(", seeks "); out_dec(S.seeks); out("\n");
    gui_set_connection(GUI_CONN_OFFLINE, "OFFLINE-DEMO Store: geladen (Start 2), kein WhatsApp");
    t0 = ticks_now(); gui_redraw_all(); t1 = ticks_now(); timing("full paint", t0, t1);
    /* one message, then the idle flush: the typical cost in the chat loop */
    c = store_chat_find(&S, "4917000123456", ""); if (c < 0) c = 0;
    store_add(&S, 0, 1, BASE + 20000, STORE_ST_PENDING, STORE_SRC_LOCAL, STORE_KIND_TEXT, "Eine getippte Zeile", 19, &refs[0]); rchat[0] = 0;
    t0 = ticks_now(); rc = store_flush(&S); t1 = ticks_now();
    step(rc == 0, "start 2: flush after one message");
    timing("store_flush: one appended message + chats file", t0, t1);
    store_set_status(&S, 0, refs[0], STORE_ST_SENT);
    t0 = ticks_now(); rc = store_flush(&S); t1 = ticks_now();
    step(rc == 0, "start 2: flush after a status change");
    timing("store_flush: chats file only (status change)", t0, t1);
    for (i = 0; i < 9; i++) { c = (int)(((ULONG)i * 5) % 12); store_add(&S, c, 0, BASE + 21000 + (ULONG)i * 100, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, lines[(i + 3) & 7], (uint32_t)dslen(lines[(i + 3) & 7]), &ref); if (i < 2) { refs[i + 1] = ref; rchat[i + 1] = c; } }
    store_set_status(&S, rchat[1], refs[1], STORE_ST_DELIVERED); store_set_status(&S, rchat[2], refs[2], STORE_ST_READ);
    store_chat_name(&S, 3, "Papa (Festnetz)", STORE_NAME_CONTACT);
    t0 = ticks_now(); rc = store_flush(&S); t1 = ticks_now();
    step(rc == 0, "start 2: flush after nine messages, two statuses, one name");
    timing("store_flush: nine appends + chats file", t0, t1);

    /* ---- start 3: open and load again ---- */
    gui_init(arena, sizeof arena);
    calls0 = io_calls; t0 = ticks_now();
    rc = store_open(&S, &io);
    chats_to_gui();
    fed = 0; n = (ULONG)store_load_tail(&S, scratch, sizeof scratch, to_gui, 0);
    settle();
    t1 = ticks_now();
    { ULONG want = 0; for (c = 0; c < STORE_CHATS_MAX; c++) if (S.chat[c].used) want += S.chat[c].n_tail;
      step(rc == 12 && n == want && fed == want && want == 12 * 4 + 1 + 1, "start 3: every tail entry loaded (50 = 40 + 10 appended, none fell out)");
      out("info: tails "); out_dec(want); out(", loaded "); out_dec(n); out(", seeks "); out_dec(S.seeks); out(", bad "); out_dec(S.bad_refs); out(", io calls "); out_dec(io_calls - calls0); out("\n"); }
    step(S.chat[3].name_src == STORE_NAME_CONTACT, "start 3: address-book name persisted");
    timing("store_open + load (start 3)", t0, t1);
    gui_set_connection(GUI_CONN_OFFLINE, "OFFLINE-DEMO Store: geladen (Start 3), kein WhatsApp");
    gui_redraw_all();
    out("mem: chip "); out_dec(AvailMem(MEMF_CHIP)); out(" (-"); out_dec(chip0 - AvailMem(MEMF_CHIP)); out("), fast "); out_dec(AvailMem(MEMF_FAST)); out(" (-"); out_dec(fast0 - AvailMem(MEMF_FAST)); out(")\n");
    for (k = 0; k < 50; k++) { LONG key = scr_wait_key(5); if (gui_pump(key) == GUI_ACT_QUIT) break; gui_redraw_dirty(); }
    scr_close();
    out("info: total "); out_dec((ticks_now() - t_start) * 20); out(" ms, io calls "); out_dec(io_calls); out("\n");
    out(fails ? "RESULT: FAIL " : "RESULT: PASS "); out_dec((ULONG)fails); out(" failed step(s)\n");
end:
    if (logfile) Close(logfile);
    done = Open((STRPTR)"SYS:done", MODE_NEWFILE); if (done) Close(done);
    CloseLibrary((struct Library *)DOSBase);
    return fails ? 5 : 0;
}
