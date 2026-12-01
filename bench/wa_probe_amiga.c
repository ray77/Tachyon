/*
 * Tachyon - the WhatsApp connection probe on the Amiga (Kickstart 1.3, bsdsocket.library via net/bsdsock_io.c).
 *
 * Same protocol core as the host probe (tests/wa_probe_core.c): TCP -> TLS 1.3 -> WebSocket -> Noise XX
 * with the heartbeat armed, against web.whatsapp.com through whatever SANA-II device the running TCP/IP
 * stack (TheWire13) drives. Everything is logged with DateStamp timestamps to the console and
 * SYS:result.txt; SYS:done is created last for the host script. Freestanding: no C library.
 *
 * Files in the client's directory - the assign Tachyon: when it exists (an installed disk: DH0:Tachyon, docs/RELEASE.md),
 * else SYS: (tools/run-fsuae-net.sh writes them for the emulated runs; on an installed system only the files the client
 * writes itself exist):
 *   seed.bin   the seed file (docs/RNG.md): 64 bytes mixed into the entropy pool at start, rewritten with fresh DRBG
 *              output at the end of every run. Without it the client collects entropy from the user first (mouse and
 *              key timings against the CIA timers and the beam, 256 events) - on the host-driven runs the script
 *              writes 64 bytes of /dev/urandom here. Network timing reseeds the DRBG while online.
 *   now.txt    "YYYYMMDDHHMMSSZ" for the certificate validity check, used when the Amiga clock is in 1978 and no
 *              mini_ntp sets it (the installed Startup-Sequence runs mini_ntp after the stack; the client waits for it)
 *   probe.txt  present: the plain connection probe (handshake, first frame, close) instead of the chat client
 *   offline.txt  present: stop before the DNS lookup (screen, entropy, stack and clock are exercised, no connection):
 *              the release test boots the installed disk this way without touching WhatsApp (tools/test-release.sh)
 *   waip.txt   dotted address of web.whatsapp.com, fallback when the stack's DNS fails
 *   gap.txt    seconds of X25519 ladders between ServerHello and ClientFinish (default 0: the real
 *              Noise computation on the 68000 already takes 25-40 s)
 *   noisecache.bin  optional, 32 bytes: fingerprint of WhatsApp's verified intermediate Noise certificate from
 *              an earlier run (host or Amiga); written back after a successful run (ENVARC: in the client)
 *   chat.txt   present (with pair.txt): the interim chat (docs/SIGNAL.md). Line 1: the peer's number (JID user, digits; the
 *              phone is device 0), line 2: a text to send once after <active/> (may be empty), line 3: seconds to stay
 *              online (default 180). Typed lines in the console window go to the peer; incoming texts are printed.
 *              Sessions live in tachyon.sessions (written as .tmp, then renamed).
 *   pair.txt   present: pairing / login mode (docs/PROTOCOL.md 11) instead of the plain probe; the chat interface (ui/gui.c,
 *              docs/UI.md "Client-Oberfläche") takes the screen for the whole run: chat list, conversation, status line with
 *              the connection state, typed lines go to the selected chat, incoming texts and acks appear as they arrive.
 *              The credentials record
 *              tachyon.creds (proto/creds.c) is loaded when present (paired -> login, else the stored identity
 *              pairs); without it a new identity is generated. The QR codes are drawn on the client screen
 *              (ui/screen.c, 8x4 or 6x3 pixels per module) with a countdown; the record is written as soon as the
 *              pairing is complete and again after the run.
 * The three X25519 key pairs (TLS, Noise static, Noise ephemeral) are computed first, while the stack is
 * still starting, so none of it sits in the connected window.
 */
#include <exec/types.h>
#include <exec/execbase.h>
#include <exec/memory.h>
#include <exec/interrupts.h>
#include <hardware/intbits.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include "../net/bsdsock_io.h"
#include "../tests/wa_probe_core.h"
#include "../proto/creds.h"
#include "../proto/prekeys.h"
#include "../proto/nextkeys.h"
#include "../proto/signal.h"
#include "../ui/screen.h"
#include "../ui/gui.h"
#include "../../ui/lang.h"                                           /* the visible texts, English / German */
#include "../ui/sound.h"
#include "../proto/store.h"
static void notify_play(void);                 /* below: the notification sound on an incoming text */

struct ExecBase *SysBase;
struct DosLibrary *DOSBase;

static BPTR con, logfile, owncon;    /* owncon: our CON: window when stdout is not a console (run >NIL: in the Startup-Sequence) */
static bsdsock_io net;
static ULONG tick0;
#define STACK_RESERVE (128UL * 1024UL)   /* held while TheWire13 starts, freed when it answers (see Tachyon:ready below) */
#define STACK_KEEP    (64UL * 1024UL)    /* Fast RAM the stack itself needs on the 2 MiB machine (live run 30: 68 KB -> 20 KB) */
static APTR stack_reserve; static ULONG stack_reserve_n;
static ULONG wa_addr;
static char aline[300];

static int str_len(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int gui_on;                           /* below: the chat interface owns the screen */
/* With the GUI up, log lines are collected and written in one go: every Write() to  costs the 68000 about 0.2 s
 * (live run 14: three lines per received message), so the buffer is flushed when a receive slice ends empty, every
 * 2 s while the CPU computes (progress_tick), when it is full, and in finish(). At most 1 KB is lost in a crash. */
static char logbuf[1024]; static int logbuf_n;
static void log_flush(void)
{
    if (!logbuf_n) return;
    if (con) Write(con, (APTR)logbuf, logbuf_n);
    if (logfile) Write(logfile, (APTR)logbuf, logbuf_n);
    logbuf_n = 0;
}
static void out(const char *s)
{
    int n = str_len(s), i;
    if (!gui_on || n > (int)sizeof logbuf) {
        log_flush();
        if (con) Write(con, (APTR)s, n);
        if (logfile) Write(logfile, (APTR)s, n);
        return;
    }
    if (logbuf_n + n > (int)sizeof logbuf) log_flush();
    for (i = 0; i < n; i++) logbuf[logbuf_n + i] = s[i];
    logbuf_n += n;
}

/* Elapsed time is counted in vertical blanks by our own interrupt server (bench/amiga/vbtick.s: 50 Hz PAL, 60 Hz
 * NTSC), NOT read from DateStamp: the DOS clock jumps when mini_ntp or setclock sets it while the client runs (from
 * 1978 to today on an A500 without battery clock, or by an hour in the release test), and every timeout and log
 * timestamp jumped with it (seen: "+4291404.81s" after mini_ntp set UTC). The CIA TOD counters are no alternative:
 * CIA-A TOD stood still in FS-UAE (the client hung on its first timeout). */
#define REG8(a)  (*(volatile UBYTE *)(a))
extern void vb_server(void);
static volatile ULONG vb_ticks; static struct Interrupt vb_int; static int vb_added;
static void vb_start(void)
{
    vb_int.is_Node.ln_Type = NT_INTERRUPT; vb_int.is_Node.ln_Pri = -60; vb_int.is_Node.ln_Name = (char *)"Tachyon ticks";
    vb_int.is_Data = (APTR)&vb_ticks; vb_int.is_Code = vb_server;
    AddIntServer(INTB_VERTB, &vb_int); vb_added = 1;
}
static void vb_stop(void) { if (vb_added) { RemIntServer(INTB_VERTB, &vb_int); vb_added = 0; } }
static ULONG ticks_now(void) { return vb_ticks; }
static uint32_t now_ms(void)
{
    ULONG t = ticks_now() - tick0, hz = ((struct ExecBase *)SysBase)->VBlankFrequency; if (hz < 50 || hz > 60) hz = 50;
    return (t / hz) * 1000UL + (t % hz) * 1000UL / hz;
}

/* progress while the 68000 computes (identity 18 s, TLS 32 s, Noise 41 s, pair-success verify + sign 19 s): the
 * CRYPTO_YIELD hook prints a dot every 2 s on the console (not into the log file) and, with the screen open, in its
 * bottom line - otherwise the user takes the silent AmigaDOS window for a crash. The heartbeat chains to this hook. */
static int screen_open;
static int qr_visible;                       /* gui_on (above): the chat interface owns the screen (pair/login mode); a QR code covers it */
static void gui_tick(void);
static uint32_t gui_last_tick;
static uint32_t prog_last; static int con_dots, scr_dots;
static void progress_tick(void *ctx)
{
    static uint32_t calls; uint32_t now; (void)ctx;
    /* without the GUI: DateStamp only every 16th yield (X25519 yields often). With it: every yield - AES-GCM yields only
     * every 64 blocks (~0.25 s on the 68000), and with the 16-fold divisor the keys were echoed every 3-4 s while a
     * TLS record or the 166 KB frame was decrypted (live attempt 7b: "typing is very slow") */
    if ((++calls & 15) && !gui_on) return;
    now = now_ms();
    if (gui_on) gui_fade_tick(now);                         /* the cursor keeps breathing while the 68000 computes */
    if (gui_on && now - gui_last_tick >= 200) gui_tick();   /* keys and the clock while the 68000 computes (X3DH: a minute) */
    if (now - prog_last < 2000) return;
    prog_last = now;
    log_flush();                                            /* lines logged during a long computation reach the file every 2 s */
    if (con) { Write(con, (APTR)".", 1); con_dots++; }
    if (screen_open && !gui_on) {
        if (scr_dots >= 76) { scr_fill(0, SCR_H - 10, SCR_W, 8, SCR_PAL_BG); scr_dots = 0; }
        scr_text(8 + 8 * scr_dots++, SCR_H - 10, SCR_PAL_LTGREY, ".");
    }
}
static void log_line(void *ctx, const char *s)
{
    (void)ctx;
    if (con_dots) { if (con) Write(con, (APTR)"\n", 1); con_dots = 0; }
    wa_fmt(aline, sizeof aline, "+%7Ts  %s\n", now_ms(), s);
    out(aline);
    prog_last = now_ms();
}
static void logf1(const char *fmt, const char *a, uint32_t b) { char l[200]; wa_fmt(l, sizeof l, fmt, a, b); log_line(0, l); }

static LONG read_file(const char *name, uint8_t *buf, LONG cap)
{
    BPTR f = Open((STRPTR)name, MODE_OLDFILE); LONG n;
    if (!f) return -1;
    n = Read(f, buf, cap);
    Close(f);
    return n;
}

/* the client's directory: the assign Tachyon: (StartTachyon on an installed disk, docs/RELEASE.md), else  (the host-driven
 * runs boot with the files on DH0:; vamos). Decided once at start without a DOS requester; TP() builds a path (4 rotating buffers,
 * so two paths may be live in one call, e.g. Rename). */
static const char *tdir = "SYS:";
static const char *TP(const char *name)
{
    static char bufs[4][64]; static int next; char *b = bufs[next++ & 3]; int i = 0, k;
    for (k = 0; tdir[k] && i < 63; k++) b[i++] = tdir[k];
    for (k = 0; name[k] && i < 63; k++) b[i++] = name[k];
    b[i] = 0;
    return b;
}
static void tdir_detect(void)
{
    struct Process *me = (struct Process *)FindTask(0); APTR old = me->pr_WindowPtr; BPTR l;
    me->pr_WindowPtr = (APTR)-1;                                      /* no "Please insert volume Tachyon" requester */
    if ((l = Lock((STRPTR)"Tachyon:", SHARED_LOCK)) != 0) { UnLock(l); tdir = "Tachyon:"; }
    me->pr_WindowPtr = old;
}

/* the language of every visible text (docs/UI.md "Sprache"): tachyon.lang holds "de" or "en"; no file = English.
 * Written when the user switches in the help (GUI_ACT_LANGUAGE). */
static void lang_load(void)
{
    uint8_t b[4]; LONG n = read_file(TP("tachyon.lang"), b, sizeof b);
    gui_set_language(n >= 2 && (b[0] == 'd' || b[0] == 'D'));
}
static void lang_save(void)
{
    BPTR f = Open((STRPTR)TP("tachyon.lang"), MODE_NEWFILE);
    if (!f) { log_line(0, "lang: cannot write tachyon.lang"); return; }
    Write(f, (APTR)(lang_cur ? "de\n" : "en\n"), 3); Close(f);
    logf1("lang: %s written to tachyon.lang", lang_cur ? "de" : "en", 0);
}

/* DateStamp days (since 1978-01-01) -> "YYYYMMDDHHMMSSZ"; 1 if the year is plausible for a live certificate check */
static int clock_string(char *s)
{
    struct DateStamp ds; ULONG z, era, doe, yoe, doy, mp, y, m, d, hh, mm, ss;
    DateStamp(&ds);
    z = (ULONG)ds.ds_Days + 2922 + 719468;         /* days since 1970-01-01, then shifted to 0000-03-01 (H. Hinnant) */
    era = z / 146097; doe = z - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = yoe + era * 400; doy = doe - (365 * yoe + yoe / 4 - yoe / 100); mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1; m = mp < 10 ? mp + 3 : mp - 9; if (m <= 2) y++;
    hh = (ULONG)ds.ds_Minute / 60; mm = (ULONG)ds.ds_Minute % 60; ss = (ULONG)ds.ds_Tick / 50;
    wa_fmt(s, 16, "%04u%02u%02u%02u%02u%02uZ", y, m, d, hh, mm, ss);
    return y >= 2025;
}

/* ---- pairing: credentials file and the QR screen ------------------------------------------------- */
static wa_creds creds; static int pair_mode; static wa_prekeys prekeys; static wa_nextkeys nextkeys;
static sig_store *sessions; static uint8_t *sessions_rec;      /* Chip RAM (chip_alloc), the record buffer serves reading and writing */
static char chat_peer[32], chat_text[200];

/* ---- entropy (docs/RNG.md): a SHA-256 pool fed with the seed file, the timers of both CIAs, the beam position, the
 * mouse counters and the DOS clock at every event (keys, received packets, polls); the DRBG is instantiated from it
 * and reseeded while online. Emulation is deterministic - only the seed file and the user's timings count there. */
static rng_pool pool; static uint32_t pool_events, pool_net_samples, pool_reseeds; static int have_seed_file;
#define REG16(a) (*(volatile UWORD *)(a))
static void entropy_sample(uint32_t tag)
{
    uint8_t s[24]; struct DateStamp ds;
    DateStamp(&ds);
    s[0] = REG8(0xBFE401); s[1] = REG8(0xBFE501); s[2] = REG8(0xBFE601); s[3] = REG8(0xBFE701);   /* CIA-A timers A/B */
    s[4] = REG8(0xBFD400); s[5] = REG8(0xBFD500); s[6] = REG8(0xBFD600); s[7] = REG8(0xBFD700);   /* CIA-B timers A/B */
    s[8] = REG8(0xBFE801); s[9] = REG8(0xBFD800);                                                  /* TOD low bytes (50 Hz / HSync) */
    { UWORD v = REG16(0xDFF004), h = REG16(0xDFF006), j = REG16(0xDFF00A);                       /* VPOSR, VHPOSR, JOY0DAT (mouse) */
      s[10] = (uint8_t)(v >> 8); s[11] = (uint8_t)v; s[12] = (uint8_t)(h >> 8); s[13] = (uint8_t)h; s[14] = (uint8_t)(j >> 8); s[15] = (uint8_t)j; }
    s[16] = (uint8_t)(ds.ds_Tick >> 8); s[17] = (uint8_t)ds.ds_Tick; s[18] = (uint8_t)(ds.ds_Minute >> 8); s[19] = (uint8_t)ds.ds_Minute;
    s[20] = (uint8_t)(tag >> 24); s[21] = (uint8_t)(tag >> 16); s[22] = (uint8_t)(tag >> 8); s[23] = (uint8_t)tag;
    rng_add(&pool, s, sizeof s);
}
/* a packet or key event while online: every 32nd sample reseeds the core's DRBG from the pool */
static void entropy_event(uint32_t tag)
{
    entropy_sample(tag); pool_events++;
    if (pool_events % 32 == 0 && wa_probe_reseed(pool.pool, 32)) pool_reseeds++;
}
static void write_seed_file(const char *why)
{
    uint8_t seed[64]; BPTR f; char l[96];
    if (!wa_probe_random(seed, 64)) return;
    f = Open((STRPTR)TP("seed.bin"), MODE_NEWFILE);
    if (!f) { log_line(0, "rng: cannot write seed.bin"); return; }
    Write(f, seed, 64); Close(f);
    wa_fmt(l, sizeof l, "rng: seed file seed.bin written (%s; %u events, %u reseeds)", why, pool_events, pool_reseeds); log_line(0, l);
}

/* the big buffers (receive buffers of the core, session store and record) live in Chip RAM: Fast RAM is the scarce
 * one on a 2 MiB machine (the stack, the code and the static data of the probe fill it), Chip has ~300 KB to spare and
 * the CPU reads it at full speed outside the display DMA slots */
static APTR chip_blocks[12]; static ULONG chip_sizes[12]; static int chip_n;
static void *chip_alloc(void *ctx, uint32_t n)
{
    APTR p; (void)ctx;
    if (chip_n >= 12) return 0;
    p = AllocMem(n, MEMF_CHIP | MEMF_CLEAR);
    if (!p) return 0;
    chip_blocks[chip_n] = p; chip_sizes[chip_n] = n; chip_n++;
    return p;
}
static void chip_free_all(void) { while (chip_n) { chip_n--; FreeMem(chip_blocks[chip_n], chip_sizes[chip_n]); } }

/* the session store: SYS:tachyon.sessions.tmp first, then the old record is deleted and the new one renamed into place
 * (AmigaDOS Rename does not overwrite), so a crash never leaves a torn record under the real name */
static void write_sessions(void *ctx)
{
    uint32_t n; BPTR f; (void)ctx;
    if (!sessions || !(n = sig_store_write(sessions_rec, SIG_STORE_MAX_SIZE, sessions))) return;
    f = Open((STRPTR)TP("tachyon.sessions.tmp"), MODE_NEWFILE);
    if (!f) { log_line(0, "sessions: cannot write tachyon.sessions.tmp"); return; }
    if (Write(f, sessions_rec, n) != (LONG)n) { Close(f); log_line(0, "sessions: short write"); return; }
    Close(f);
    DeleteFile((STRPTR)TP("tachyon.sessions"));
    if (!Rename((STRPTR)TP("tachyon.sessions.tmp"), (STRPTR)TP("tachyon.sessions"))) log_line(0, "sessions: rename failed");
    else logf1("sessions: tachyon.sessions written (%s%u sessions)", "", sessions->n);
}
/* a typed line from the console window, without blocking (CON: hands over whole lines) */
static int chat_input(void *ctx, char *line, uint32_t cap)
{
    LONG n; uint32_t i; (void)ctx;
    if (!con || !WaitForChar(con, 1)) return 0;
    n = Read(con, line, cap - 1);
    if (n <= 0) return 0;
    for (i = 0; i < (uint32_t)n && line[i] != '\n' && line[i] != '\r'; i++) ;
    line[i] = 0;
    return 1;
}
static void chat_recv(void *ctx, const char *from, const char *text)
{
    char l[260]; (void)ctx;
    wa_fmt(l, sizeof l, "\n*** %s: %s\n\n", from, text);
    if (con_dots) { if (con) Write(con, (APTR)"\n", 1); con_dots = 0; }
    if (con) Write(con, (APTR)l, str_len(l));
}


/* ---- the chat interface (ui/gui.c): the core's event callbacks feed the model, the ticks paint and read keys ---------- */
#define GUI_ARENA_SIZE (32UL * 1024UL)       /* 512 descriptors + 24 KiB text; 48 KiB left no Chip RAM for the staging buffer (live attempt 7) */
static UBYTE *gui_arena; static int gui_arena_chip;                 /* Fast RAM when the stack left enough, else Chip */
static ULONG fast_before_gui, fast_after_gui;
static char self_jid[GUI_JID_MAX];                                   /* "<own number>@s.whatsapp.net": the self chat */
static const char *host_now = "";                                     /* now.txt when the Amiga clock is unset (main sets it) */
static uint32_t unix_base, unix_base_ms;                             /* the server's clock (t attributes) anchored to now_ms */
static int gui_in, gui_quit;                                         /* reentrancy guard; Esc Esc / Amiga-Q seen */
static uint32_t gui_ticks, gui_tick_sum, gui_tick_max, gui_sec_last, gui_slow_ticks;
static UBYTE chat_named[GUI_MAX_CHATS];                              /* 1 = the chat shows a pushname, not the number */
static UBYTE chat_lidkey[GUI_MAX_CHATS];                             /* 1 = keyed by a LID whose number is unknown, shown as "Kontakt" */
/* lines composed in the GUI wait here for the core's chat_input_to (one per linger-loop iteration, at most 1 s later) */
struct out_line { char user[32]; int lid; ULONG gui_id; int len; int st_chat; uint32_t st_ref; char text[504]; };
static struct out_line outq[4]; static int outq_head, outq_n; static ULONG sending_gui_id; static int sending_st_chat = -1; static uint32_t sending_st_ref;
static uint32_t outq_pushed, outq_woken;                                 /* lines queued / early returns from io_recv (one per line) */
/* our message ids on the wire -> GUI message ids, for the server's <ack> and the peer's <receipt> */
struct sent_ref { char msg_id[24]; ULONG gui_id; int st_chat; uint32_t st_ref; }; static struct sent_ref sent[8]; static int sent_next;

static int str_eq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static void scpy(char *d, const char *s, uint32_t cap) { uint32_t i = 0; while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; } d[i] = 0; }

/* seconds since 1970: the server's clock once a stanza carried t=, before that the Amiga clock (DateStamp) when it is
 * set, else the host time from now.txt ("YYYYMMDDHHMMSSZ", anchored at program start by gui_start) */
static uint32_t now_unix(void)
{
    struct DateStamp ds;
    if (unix_base) return unix_base + (now_ms() - unix_base_ms) / 1000;
    DateStamp(&ds);
    if (ds.ds_Days < 17000) return 0;                                /* before 2024-07: the clock was never set (1978) */
    return ((uint32_t)ds.ds_Days + 2922) * 86400UL + (uint32_t)ds.ds_Minute * 60UL + (uint32_t)ds.ds_Tick / 50;
}
static uint32_t dig(const char *s, int n) { uint32_t v = 0; while (n--) v = v * 10 + (uint32_t)(*s++ - '0'); return v; }
static uint32_t clockstr_to_unix(const char *s)                      /* days from civil (H. Hinnant), 32-bit unsigned */
{
    uint32_t y = dig(s, 4), m = dig(s + 4, 2), d = dig(s + 6, 2), era, yoe, doy, doe;
    if (y < 2000 || m < 1 || m > 12 || d < 1) return 0;
    if (m <= 2) y--;
    era = y / 400; yoe = y - era * 400; doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1; doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (era * 146097 + doe - 719468) * 86400UL + dig(s + 8, 2) * 3600UL + dig(s + 10, 2) * 60UL + dig(s + 12, 2);
}
static int is_self(const char *user, int lid) { return str_eq(user, creds.jid_user) || (lid && creds.lid_user[0] && str_eq(user, creds.lid_user)); }
/* ---- the local store (docs/STORE.md): tachyon.chats + tachyon.msgs hold the chats, names and the last lines
 * this device saw. Loaded at start into the chat list (before the login), fed from chat_for / on_text / the send path /
 * on_ack, flushed in the idle receive slice and in finish. The 11.8 KB store struct lives in Chip RAM (model only). */
static store *st; static int store_on;
static signed char gui2store[GUI_MAX_CHATS];                             /* GUI chat -> store chat, -1 = none */
#define ST_SCRATCH 2048                                                  /* store_load_tail's read buffer (Chip, Fast is the scarce one) */
static const char *st_fname(int file) { return file == STORE_FILE_CHATS ? TP("tachyon.chats") : TP("tachyon.msgs"); }
static int32_t st_size(void *ctx, int file)
{
    BPTR f = Open((STRPTR)st_fname(file), MODE_OLDFILE); LONG n; (void)ctx;
    if (!f) return -1;
    Seek(f, 0, OFFSET_END); n = Seek(f, 0, OFFSET_BEGINNING); Close(f);
    return n;
}
static int32_t st_read(void *ctx, int file, uint32_t off, void *buf, uint32_t n)
{
    BPTR f = Open((STRPTR)st_fname(file), MODE_OLDFILE); LONG got; (void)ctx;
    if (!f) return -1;
    if (Seek(f, (LONG)off, OFFSET_BEGINNING) < 0) { Close(f); return -1; }
    got = Read(f, buf, (LONG)n); Close(f);
    return got;
}
static int st_append(void *ctx, int file, const void *buf, uint32_t n)
{
    BPTR f = Open((STRPTR)st_fname(file), MODE_READWRITE); LONG w; (void)ctx;
    if (!f) f = Open((STRPTR)st_fname(file), MODE_NEWFILE);
    if (!f) return -1;
    Seek(f, 0, OFFSET_END); w = Write(f, (APTR)buf, (LONG)n); Close(f);
    return w == (LONG)n ? 0 : -1;
}
static int st_replace(void *ctx, int file, const void *buf, uint32_t n)
{
    const char *tmp = file == STORE_FILE_CHATS ? TP("tachyon.chats.tmp") : TP("tachyon.msgs.tmp");
    BPTR f = Open((STRPTR)tmp, MODE_NEWFILE); LONG w; (void)ctx;
    if (!f) return -1;
    w = Write(f, (APTR)buf, (LONG)n); Close(f);
    if (w != (LONG)n) return -1;
    DeleteFile((STRPTR)st_fname(file));
    return Rename((STRPTR)tmp, (STRPTR)st_fname(file)) ? 0 : -1;
}
static const store_io st_io = { 0, st_size, st_read, st_append, st_replace };
static int gui_of_store(int sc) { int g; for (g = 0; g < GUI_MAX_CHATS; g++) if (gui2store[g] == sc) return g; return -1; }
/* ties a GUI chat to its store chat (creating it), records a pushname; number/lidstr may be empty */
static void store_bind(int g, const char *number, const char *lidstr, const char *pushname)
{
    int sc;
    if (!store_on || g < 0) return;
    if (gui2store[g] < 0) {
        sc = store_chat_get(st, number ? number : "", lidstr ? lidstr : "", 0);
        if (sc < 0) return;
        gui2store[g] = (signed char)sc;
        if (!chat_named[g] && st->chat[sc].name[0]) { gui_set_chat_name(g, st->chat[sc].name); chat_named[g] = 1; }
    } else sc = gui2store[g];
    if (pushname && *pushname) store_chat_name(st, sc, pushname, STORE_NAME_PUSH);
}
static int store_tail_cb(void *ctx, int chat, uint32_t ref, int from_me, uint32_t ts, int status, int source, int kind, const char *text, uint32_t len)
{
    int g = gui_of_store(chat); (void)ctx; (void)ref; (void)source; (void)kind;
    if (g >= 0) gui_add_message(g, from_me, ts, text, (int)len, from_me ? status : GUI_ST_READ);
    return 1;                                                           /* 1 = go on (0 would stop the load after the first line, live run 22) */
}
static int self_chat(void);                                              /* below: the "Du" chat */
static void store_start(void)
{
    int r, sc, g, i; char l[120];
    for (i = 0; i < GUI_MAX_CHATS; i++) gui2store[i] = -1;
    st = (store *)chip_alloc(0, sizeof(store));
    if (!st) { log_line(0, "store: no Chip RAM for the store, history off"); return; }
    r = store_open(st, &st_io);
    if (r < 0) { wa_fmt(l, sizeof l, "store: %s, starting empty", store_errstr(r), 0); log_line(0, l); }
    store_on = 1;
    for (sc = 0; sc < (int)st->n; sc++) {
        const store_chat *c = &st->chat[sc]; char jid[GUI_JID_MAX];
        if (store_chat_nameonly(st, sc)) continue;                       /* after "Alle Chats l\xF6schen": only the name is kept, no list entry */
        if (is_self(c->user, 0) || (c->lid[0] && is_self(c->lid, 1))) g = self_chat();
        else {
            store_chat_jid(st, sc, jid, sizeof jid);
            g = gui_find_chat(jid);
            if (g < 0) g = gui_add_chat(jid, c->name[0] ? c->name : c->user[0] ? c->user : "Kontakt");
            if (g >= 0) { chat_named[g] = c->name[0] != 0; chat_lidkey[g] = (UBYTE)(!c->user[0] && !c->name[0]); }
        }
        if (g >= 0) gui2store[g] = (signed char)sc;
    }
    { uint32_t t0 = now_ms(); UBYTE *scratch = (UBYTE *)chip_alloc(0, ST_SCRATCH); int loaded = store_load_tail(st, scratch, scratch ? ST_SCRATCH : 0, store_tail_cb, 0);
      for (g = gui_chat_count() - 1; g >= 0; g--) gui_select_chat(g);   /* loading counted the old lines as unread: clear, end on chat 0 */
      wa_fmt(l, sizeof l, "store: %u chats, %u lines loaded from tachyon.chats/.msgs", (uint32_t)st->n, (uint32_t)(loaded < 0 ? 0 : loaded));
      log_line(0, l); wa_fmt(l, sizeof l, "store: loading took %u ms", now_ms() - t0, 0); log_line(0, l); }
}
static void store_idle(void) { if (store_on && store_dirty(st)) store_flush(st); }
static int chat_for(const char *user, int lid, const char *pushname);
/* the self chat: "Du", fixed (live run 21: the user's own phone wrote under its LID, which the creds did not know as ours,
 * so chat_for found the self chat through the session entry and gave it the pushname) */
static int self_chat(void)
{
    int c = gui_find_chat(self_jid);
    if (c < 0) { c = gui_add_chat(self_jid, T(L_YOU)); if (c >= 0) chat_named[c] = 1; }
    if (c >= 0) { gui_set_chat_name(c, T(L_YOU)); store_bind(c, creds.jid_user, creds.lid_user, T(L_YOU)); }
    return c;
}
/* the chats known before any text arrives: "Du", the console peer, one per session entry with a known number */
static void seed_chats(void)
{
    uint32_t i;
    if (creds.jid_user[0]) self_chat();
    if (chat_peer[0]) chat_for(chat_peer, 0, 0);
    if (sessions) for (i = 0; i < sessions->n; i++)                      /* a LID-only entry (number unknown) waits for its first text */
        if (!sessions->e[i].lid || sessions->e[i].alt[0] || is_self(sessions->e[i].user, 1)) chat_for(sessions->e[i].user, sessions->e[i].lid, 0);
}
static int gui_conn_now;                                                  /* the last state given to gui_set_connection */
static void gui_conn_set(int state, const char *detail) { gui_conn_now = state; gui_set_connection(state, detail); }
/* GUI_ACT_WIPE_HISTORY ("Alle Chats l\xF6schen", J): the message log is emptied, the GUI forgets every chat and message and
 * shows only "Du" again (the user's rule: like a first start, the store keeps the number/LID -> name mapping so a contact
 * reappears with its name); sessions, creds, prekeys and caches stay. Queued/sending lines lose their bubble and store refs. */
static void wipe_history(void)
{
    int i, r = 0; char l[64];
    if (store_on) r = store_wipe(st);
    gui_clear_all();
    for (i = 0; i < GUI_MAX_CHATS; i++) { gui2store[i] = -1; chat_named[i] = 0; chat_lidkey[i] = 0; }
    for (i = 0; i < 8; i++) sent[i].msg_id[0] = 0;
    for (i = 0; i < 4; i++) { outq[i].gui_id = 0; outq[i].st_chat = -1; }
    sending_gui_id = 0; sending_st_chat = -1;
    if (creds.jid_user[0]) self_chat();                                  /* the list starts empty but for "Du" */
    if (r < 0) wa_fmt(l, sizeof l, T(L_HISTORY_NOT_WIPED), store_errstr(r), 0);
    gui_conn_set(gui_conn_now, r < 0 ? l : T(L_HISTORY_WIPED));
    wa_fmt(l, sizeof l, "store: chats wiped by the user (store_wipe: %s), %u chats left", store_errstr(r), (uint32_t)gui_chat_count());
    log_line(0, l);
    gui_redraw_all();
}

/* the session entry that knows this address (its own or the device's other address), 0 when none */
static const sig_entry *entry_for(const char *user)
{
    uint32_t i;
    if (!sessions) return 0;
    for (i = 0; i < sessions->n; i++)
        if (str_eq(sessions->e[i].user, user) || (sessions->e[i].alt[0] && str_eq(sessions->e[i].alt, user))) return &sessions->e[i];
    return 0;
}
/* the chat for a sender/recipient: the self chat for our own number or LID, else "<user>@s.whatsapp.net" / "<lid>@lid".
 * One chat per device: a device known under two addresses (phone number and LID, sig_entry user/alt) maps to the
 * chat of either address, a new chat is keyed by the entry's canonical address (live run 16: a contact whose session
 * was stored under the LID appeared twice once the core reported the texts under the number). A pushname replaces
 * the number as the name once seen */
/* The list shows the name, else the phone number, never a LID (the user's rule, live run 17): a chat keyed by a LID
 * whose number is still unknown is labelled "Kontakt" until a pushname or the number arrives. chat_lidkey marks it. */
static int chat_for(const char *user, int lid, const char *pushname)
{
    char jid[GUI_JID_MAX]; int c; const sig_entry *e;
    if (is_self(user, lid)) return self_chat();
    wa_fmt(jid, sizeof jid, "%s@%s", user, lid ? "lid" : "s.whatsapp.net");
    c = gui_find_chat(jid);
    e = entry_for(user);
    if (e && (is_self(e->user, e->lid) || (e->alt[0] && is_self(e->alt, !e->lid)))) return self_chat();   /* our own device under an address the creds lack */
    if (c < 0 && e) {                                                    /* the device's other address may already have a chat */
        wa_fmt(jid, sizeof jid, "%s@%s", e->user, e->lid ? "lid" : "s.whatsapp.net");
        c = gui_find_chat(jid);
        if (c < 0 && e->alt[0]) { char alt[GUI_JID_MAX]; wa_fmt(alt, sizeof alt, "%s@%s", e->alt, e->lid ? "s.whatsapp.net" : "lid"); c = gui_find_chat(alt); }
        if (!e->lid || !e->alt[0]) { user = e->user; lid = e->lid; }    /* a new chat is keyed by the canonical address */
        else { user = e->alt; lid = 0; }                                 /* a LID entry with a known number: the number is the key */
        if (c < 0) wa_fmt(jid, sizeof jid, "%s@%s", user, lid ? "lid" : "s.whatsapp.net");
    }
    if (c < 0) {
        c = gui_add_chat(jid, pushname && *pushname ? pushname : lid ? "Kontakt" : user);
        if (c >= 0) { chat_named[c] = pushname && *pushname; chat_lidkey[c] = (UBYTE)(lid && !chat_named[c]); }
    } else if (pushname && *pushname && !chat_named[c]) { gui_set_chat_name(c, pushname); chat_named[c] = 1; chat_lidkey[c] = 0; }
    else if (!lid && chat_lidkey[c]) { gui_set_chat_name(c, user); chat_lidkey[c] = 0; }   /* the number became known: it replaces "Kontakt" */
    if (c >= 0) {                                                        /* the store learns both addresses and the name */
        const char *num = lid ? "" : user, *ls = lid ? user : "";
        if (e) { if (e->lid) { ls = e->user; num = e->alt; } else { num = e->user; ls = e->alt; } }
        store_bind(c, num, ls, pushname);
    }
    return c;
}

static void remember_sent(const char *msg_id, ULONG gui_id, int st_chat, uint32_t st_ref) { struct sent_ref *r = &sent[sent_next & 7]; scpy(r->msg_id, msg_id, sizeof r->msg_id); r->gui_id = gui_id; r->st_chat = st_chat; r->st_ref = st_ref; sent_next++; }
static struct sent_ref *lookup_sent(const char *msg_id) { int i; for (i = 0; i < 8; i++) if (sent[i].msg_id[0] && str_eq(sent[i].msg_id, msg_id)) return &sent[i]; return 0; }

/* GUI_ACT_SEND: the composed line becomes a pending bubble and waits in the queue for the core */
static void queue_outgoing(void)
{
    char utf8[2 * GUI_INPUT_MAX + 4]; int n = gui_take_outgoing(utf8, sizeof utf8), chat = gui_action_chat(), i; const char *jid = gui_chat_jid(chat); ULONG id; struct out_line *o;
    if (n <= 0 || !jid[0]) return;
    while (n > (int)sizeof outq[0].text - 1 || (n > 0 && ((UBYTE)utf8[n] & 0xC0) == 0x80)) n--;   /* cut at a code point (GUI_TEXT_MAX) */
    utf8[n] = 0;
    id = gui_add_message(chat, 1, now_unix(), utf8, n, GUI_ST_PENDING);
    if (outq_n >= 4) { gui_set_status(chat, id, GUI_ST_FAILED); log_line(0, "chat: outgoing queue full, line dropped"); return; }
    o = &outq[(outq_head + outq_n) & 3]; outq_n++; outq_pushed++;
    o->st_chat = -1; o->st_ref = 0;
    if (store_on && chat >= 0 && gui2store[chat] >= 0) { o->st_chat = gui2store[chat]; store_add(st, o->st_chat, 1, now_unix(), STORE_ST_PENDING, STORE_SRC_LOCAL, STORE_KIND_TEXT, utf8, (uint32_t)n, &o->st_ref); }
    for (i = 0; jid[i] && jid[i] != '@' && i + 1 < (int)sizeof o->user; i++) o->user[i] = jid[i];
    o->user[i] = 0; o->lid = jid[i] == '@' && jid[i + 1] == 'l'; o->gui_id = id; o->len = n;
    for (i = 0; i <= n; i++) o->text[i] = utf8[i];
}
/* the core asks once per linger-loop iteration: GUI lines first (with their destination), then a console line (to chat_user) */
static int chat_input_to(void *ctx, char *user, uint32_t ucap, uint32_t *device, int *lid, char *line, uint32_t cap)
{
    *device = 0; *lid = 0; user[0] = 0;
    if (outq_n) {
        struct out_line *o = &outq[outq_head & 3]; uint32_t i;
        outq_head++; outq_n--;
        scpy(user, o->user, ucap); *lid = o->lid; sending_gui_id = o->gui_id; sending_st_chat = o->st_chat; sending_st_ref = o->st_ref;
        log_line(0, "chat: a typed line goes to the core now"); log_flush();   /* on disk before the send: live run 28 froze somewhere after it */
        for (i = 0; i < (uint32_t)o->len && i + 1 < cap; i++) line[i] = o->text[i];
        line[i] = 0;
        return 1;
    }
    if (gui_quit) { gui_quit = 0; scpy(line, "/quit", cap); return 1; }
    return chat_input(ctx, line, cap);
}
/* F3 + number + Return (GUI_ACT_NEW_CHAT): the chat for that number is opened (created and stored when new) and selected */
static void new_chat_by_number(void)
{
    char num[64]; int c; char l[96];
    if (gui_take_outgoing(num, sizeof num) <= 0) return;
    c = chat_for(num, 0, 0);
    if (c < 0) { log_line(0, "chat: chat list full (32), new chat not created"); return; }
    gui_select_chat(c);
    wa_fmt(l, sizeof l, "chat: new chat %s opened by the user (F3)", num, 0); log_line(0, l);
}
/* one GUI step: a key (poll), the clock, what changed on the screen; never blocks, ~25 ms for a key echo, 140 ms for a
 * new message, up to 0.5 s for a chat switch (docs/UI.md). Called from io_recv's slices and from the yield hook. */
static void gui_tick(void)
{
    uint32_t t0, d, u; LONG key; int act, n;
    if (!gui_on || gui_in || qr_visible) return;
    gui_in = 1; t0 = now_ms();
    /* every key that waits in the window's queue, up to 32 per tick: during a long computation ticks are 200 ms apart
     * (live run 6: one key per tick made typing crawl), the echo is drawn once afterwards */
    for (n = 0; n < 32; n++) {
        key = scr_wait_key(0);
        if (key == SCR_KEY_TIMEOUT && n) break;
        if (key != SCR_KEY_TIMEOUT) entropy_event((uint32_t)key);                                  /* a key or click: its timing goes into the pool */
        act = gui_pump(key);
        if (act == GUI_ACT_SEND) queue_outgoing();
        else if (act == GUI_ACT_QUIT) gui_quit = 1;
        else if (act == GUI_ACT_WIPE_HISTORY) wipe_history();
        else if (act == GUI_ACT_NEW_CHAT) new_chat_by_number();
        else if (act == GUI_ACT_LANGUAGE) { lang_save(); if (creds.jid_user[0]) self_chat(); }   /* the self chat is renamed "You"/"Du" */
        if (key == SCR_KEY_TIMEOUT) break;
    }
    u = now_unix();
    if (u != gui_sec_last) { gui_sec_last = u; gui_set_time(u); }
    gui_redraw_dirty();
    d = now_ms() - t0; gui_ticks++; gui_tick_sum += d; if (d > gui_tick_max) gui_tick_max = d; if (d > 100) gui_slow_ticks++;
    gui_last_tick = now_ms(); gui_in = 0;
}

/* ---- the core's event callbacks ---- */
static void on_state(void *ctx, int state, const char *detail)
{
    char l[64]; (void)ctx;
    if (!gui_on) return;
    switch (state) {
    case WA_CONN_TLS:    gui_conn_set(GUI_CONN_CONNECTING, T(L_CONN_TLS)); break;
    case WA_CONN_WS:     gui_conn_set(GUI_CONN_HANDSHAKE, T(L_CONN_WS)); break;
    case WA_CONN_NOISE:  gui_conn_set(GUI_CONN_HANDSHAKE, creds.paired ? T(L_CONN_NOISE_LOGIN) : T(L_CONN_NOISE_PAIR)); break;
    case WA_CONN_LOGIN:  wa_fmt(l, sizeof l, T(L_CONN_LOGGED_IN), creds.jid_device); gui_conn_set(GUI_CONN_ONLINE, l); break;
    case WA_CONN_ONLINE: gui_conn_set(GUI_CONN_ONLINE, T(L_CONN_ONLINE)); break;
    case WA_CONN_CLOSED: gui_conn_set(GUI_CONN_OFFLINE, T(L_CONN_CLOSED)); break;
    default:             wa_fmt(l, sizeof l, T(L_CONN_ERROR), detail && detail[0] == 'R' && detail[7] == ' ' ? detail + 8 : detail ? detail : "?"); gui_conn_set(GUI_CONN_ERROR, l); break;
    }
    gui_redraw_dirty();
}
static void on_time(void *ctx, uint32_t unix_seconds)
{
    (void)ctx;
    if (!unix_seconds || unix_seconds < now_unix()) return;             /* an older t= (offline stanza) is not the server's clock */
    if (!unix_base) { char l[96]; wa_fmt(l, sizeof l, "clock: server time %u, the GUI clock follows it (Amiga clock %s)", unix_seconds, now_unix() ? "was set" : "unset"); log_line(0, l); }
    unix_base = unix_seconds; unix_base_ms = now_ms();
    if (gui_on) gui_set_time(unix_seconds);
}
static void on_text(void *ctx, const char *user, uint32_t device, int lid, const char *pushname, uint32_t ts, const char *utf8, uint32_t len)
{
    int chat; (void)ctx; (void)device;
    if (!gui_on) return;
    chat = chat_for(user, lid, pushname);
    if (chat < 0) { log_line(0, "gui: chat list full (32), text not shown"); return; }
    if (!gui_add_message(chat, 0, ts ? ts : now_unix(), utf8, (int)len, GUI_ST_READ)) log_line(0, "gui: message store full, text not shown");
    if (store_on && gui2store[chat] >= 0) store_add(st, gui2store[chat], 0, ts ? ts : now_unix(), STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, utf8, len, 0);
    notify_play();                                                       /* only live incoming texts, not lines loaded from the store */
}
/* a line our own phone sent to someone else (DeviceSentMessage copy, live run 24: it showed up under "Du"): an own
 * bubble in the target chat, in the store as sent, no sound, no unread. The chat is created when needed (name from the
 * store or the number, a LID resolves through the session entry, never shown); a group gets "Gruppe" (not decrypted yet). */
static void on_own_text(void *ctx, const char *dest_user, int dest_kind, uint32_t ts, const char *utf8, uint32_t len)
{
    int chat; (void)ctx;
    if (!gui_on) return;
    if (dest_kind == WA_DEST_GROUP) {
        char jid[GUI_JID_MAX]; wa_fmt(jid, sizeof jid, "%s@g.us", dest_user, 0);
        chat = gui_find_chat(jid);
        if (chat < 0) chat = gui_add_chat(jid, "Gruppe");
        if (chat >= 0 && store_on && gui2store[chat] < 0) { int sc = store_chat_get(st, dest_user, "", 1); if (sc >= 0) { gui2store[chat] = (signed char)sc; if (st->chat[sc].name[0]) { gui_set_chat_name(chat, st->chat[sc].name); chat_named[chat] = 1; } } }
    } else chat = chat_for(dest_user, dest_kind == WA_DEST_LID, 0);
    if (chat < 0) { log_line(0, "gui: chat list full (32), own line not shown"); return; }
    if (!gui_add_message(chat, 1, ts ? ts : now_unix(), utf8, (int)len, GUI_ST_SENT)) log_line(0, "gui: message store full, own line not shown");
    if (store_on && gui2store[chat] >= 0) store_add(st, gui2store[chat], 1, ts ? ts : now_unix(), STORE_ST_SENT, STORE_SRC_LOCAL, STORE_KIND_TEXT, utf8, len, 0);
}
static void on_sent(void *ctx, const char *user, uint32_t device, int lid, const char *text, const char *msg_id, int ok)
{
    ULONG gid = sending_gui_id; int sc = sending_st_chat; uint32_t sref = sending_st_ref; (void)ctx; (void)device;
    sending_gui_id = 0; sending_st_chat = -1; sending_st_ref = 0;
    log_flush();                                                         /* the core's "msg: sent" line reaches the file at once (0.2 s) */
    if (!gui_on) return;
    if (!gid) {                                                          /* the scripted CHAT_SEND text or a console line */
        int chat = chat_for(user, lid, 0);
        if (chat < 0) return;
        gid = gui_add_message(chat, 1, now_unix(), text, -1, ok ? GUI_ST_PENDING : GUI_ST_FAILED);
        sc = -1;
        if (store_on && gui2store[chat] >= 0) { sc = gui2store[chat]; store_add(st, sc, 1, now_unix(), ok ? STORE_ST_PENDING : STORE_ST_FAILED, STORE_SRC_LOCAL, STORE_KIND_TEXT, text, (uint32_t)str_len(text), &sref); }
    } else if (!ok) { gui_set_status(-1, gid, GUI_ST_FAILED); if (store_on && sc >= 0) store_set_status(st, sc, sref, STORE_ST_FAILED); }
    if (ok && gid && msg_id && msg_id[0]) remember_sent(msg_id, gid, sc, sref);
}
static void on_ack(void *ctx, const char *msg_id, int status)
{
    struct sent_ref *r; int gs; (void)ctx;
    if (!gui_on || !(r = lookup_sent(msg_id))) return;
    gs = status == WA_MSG_SENT ? GUI_ST_SENT : status == WA_MSG_DELIVERED ? GUI_ST_DELIVERED : status == WA_MSG_READ ? GUI_ST_READ : GUI_ST_FAILED;
    gui_set_status(-1, r->gui_id, gs);
    if (store_on && r->st_chat >= 0) store_set_status(st, r->st_chat, r->st_ref, gs);       /* GUI_ST_* == STORE_ST_* */
}

/* screen + GUI before the key computation, so the user sees the state from the first second; 0 = ok */
/* The notification sound: notify.iff (IFF 8SVX, mono, 8-bit, uncompressed; tools/run-fsuae-net.sh copies
 * build/notify.iff). The BODY is read in 1 KB pieces and decimated by 2^k straight into Chip RAM so that it fits
 * NOTIFY_MAX bytes (Chip is ~13 KB short after the core buffers on the 2 MiB machine; the user's 13 KB at 22050 Hz
 * become 6.6 KB at 11025 Hz), then audio.device plays it on each incoming text (on_text). Nothing fatal: no file,
 * no channel or no Chip just means silence, with one log line. */
#define NOTIFY_MAX 8192UL
static int notify_ready, notify_plays, notify_inflight; static ULONG notify_gain, notify_peak, notify_t0;
static void notify_load(void)
{
    BPTR f; UBYTE hdr[12], ch[8], vhdr[20]; ULONG rate = 0, body = 0, n, want; int shift = 0; UBYTE *dst; char l[120]; LONG r;
    f = Open((STRPTR)TP("notify.iff"), MODE_OLDFILE);
    if (!f) return;                                                      /* no sound file: silent */
    if (Read(f, hdr, 12) != 12 || hdr[0] != 'F' || hdr[1] != 'O' || hdr[2] != 'R' || hdr[3] != 'M' || hdr[8] != '8' || hdr[9] != 'S' || hdr[10] != 'V' || hdr[11] != 'X') {
        Close(f); log_line(0, "sound: notify.iff is not an IFF 8SVX file"); return;
    }
    for (;;) {                                                           /* chunk walk: VHDR for the rate, stop at BODY */
        if (Read(f, ch, 8) != 8) { Close(f); log_line(0, "sound: notify.iff has no BODY chunk"); return; }
        n = ((ULONG)ch[4] << 24) | ((ULONG)ch[5] << 16) | ((ULONG)ch[6] << 8) | ch[7];
        if (ch[0] == 'B' && ch[1] == 'O' && ch[2] == 'D' && ch[3] == 'Y') { body = n; break; }
        if (ch[0] == 'V' && ch[1] == 'H' && ch[2] == 'D' && ch[3] == 'R' && n >= 20) {
            if (Read(f, vhdr, 20) != 20) { Close(f); return; }
            rate = ((ULONG)vhdr[12] << 8) | vhdr[13];                    /* samplesPerSec */
            if (vhdr[15] != 0) { Close(f); log_line(0, "sound: notify.iff is Fibonacci-compressed, not supported"); return; }
            Seek(f, (LONG)((n - 20) + (n & 1)), OFFSET_CURRENT);
        } else Seek(f, (LONG)(n + (n & 1)), OFFSET_CURRENT);
    }
    if (!rate || body < 2) { Close(f); return; }
    while ((body >> shift) > NOTIFY_MAX) shift++;
    want = (body >> shift) & ~1UL;
    dst = (UBYTE *)chip_alloc(0, want + 2);
    if (!dst) { Close(f); log_line(0, "sound: no Chip RAM for the notification sample"); return; }
    { ULONG left = body, out = 0, peak = 0, gain = 256; UBYTE piece[1024]; LONG body_pos = Seek(f, 0, OFFSET_CURRENT);
      while (left) {                                                     /* pass 1: the peak, so that a quiet file (the user's: 60 of 127) is raised */
          ULONG take = left < sizeof piece ? left : sizeof piece;
          r = Read(f, piece, (LONG)take);
          if (r <= 0) break;
          { ULONG pk = snd_peak(piece, (ULONG)r); if (pk > peak) peak = pk; }
          left -= (ULONG)r;
      }
      if (peak && peak < 120) gain = (120UL << 8) / peak;
      Seek(f, body_pos, OFFSET_BEGINNING);
      left = body;
      while (left && out < want) {                                       /* pass 2: decimate with the gain into Chip RAM */
          ULONG take = left < sizeof piece ? left : sizeof piece;
          take &= ~((1UL << shift) - 1); if (!take) take = left;
          r = Read(f, piece, (LONG)take);
          if (r <= 0) break;
          out += snd_decimate(dst + out, piece, (ULONG)r, shift, gain);
          left -= (ULONG)r;
      }
      want = out & ~1UL; notify_gain = gain; notify_peak = peak; }
    Close(f);
    if (snd_open() != 0) { log_line(0, "sound: audio.device gave no channel, notifications stay silent"); return; }
    snd_set_sample(dst, want, rate >> shift, 64);
    notify_ready = 1;
    wa_fmt(l, sizeof l, "sound: notify.iff %u bytes at %u Hz -> %u bytes in Chip RAM at %u Hz, one audio channel", body, rate, want, rate >> shift); log_line(0, l);
    wa_fmt(l, sizeof l, "sound: sample peak %u of 127, gain x%u.%u", notify_peak, notify_gain >> 8, ((notify_gain & 255) * 10) >> 8); log_line(0, l);
}
static void notify_play(void)
{
    char l[96]; LONG err;
    if (!notify_ready) return;
    if (snd_busy()) { log_line(0, "sound: still playing, this text makes no new sound"); return; }
    err = snd_last_error();
    if (notify_plays && err) { wa_fmt(l, sizeof l, "sound: the previous write ended with io_Error %u", (uint32_t)err, 0); log_line(0, l); }
    if (snd_play()) { notify_plays++; notify_inflight = 1; notify_t0 = now_ms(); if (notify_plays == 1) log_line(0, "sound: first notification sent to audio.device"); }
}
/* idle: the end of a write, once (live run 19 logged only the start; the parent session asked for the reply's time and io_Error) */
static void notify_idle(void)
{
    char l[96];
    if (!notify_inflight || snd_busy()) return;
    notify_inflight = 0;
    wa_fmt(l, sizeof l, "sound: write %u done after %u ms", (uint32_t)notify_plays, now_ms() - notify_t0); log_line(0, l);
    if (snd_last_error()) { wa_fmt(l, sizeof l, "sound: io_Error %u", (uint32_t)snd_last_error(), 0); log_line(0, l); }
}

static void gui_log(const char *line) { log_line(0, line); }
static int gui_start(void)
{
    uint32_t t0 = now_ms(), i; int rc; char l[160];
    if ((rc = scr_open()) != 0) { wa_fmt(l, sizeof l, "screen: scr_open failed (%u) - running without the GUI", (uint32_t)rc); log_line(0, l); return -1; }
    screen_open = 1;
    fast_before_gui = AvailMem(MEMF_FAST);
    /* the arena goes to Chip RAM: on the 2 MiB machine the probe (600 KB) and TheWire13 leave ~115 KB of Fast RAM (live
     * attempt 4), and the GUI code and statics already take ~90 KB of that; Chip has ~100 KB spare after the 80 KiB of
     * bitplanes, and the arena is only read for the model (gui_add_message 3 ms). Fast RAM only when plenty is left. */
    if (AvailMem(MEMF_FAST | MEMF_LARGEST) >= 1024UL * 1024UL) gui_arena = (UBYTE *)AllocMem(GUI_ARENA_SIZE, MEMF_FAST | MEMF_CLEAR);
    if (!gui_arena) { gui_arena = (UBYTE *)AllocMem(GUI_ARENA_SIZE, MEMF_CHIP | MEMF_CLEAR); gui_arena_chip = 1; }
    if (!gui_arena) { gui_arena = (UBYTE *)AllocMem(GUI_ARENA_SIZE, MEMF_PUBLIC | MEMF_CLEAR); gui_arena_chip = 0; }
    if (!gui_arena || gui_init(gui_arena, GUI_ARENA_SIZE) != 0) { log_line(0, "gui: no memory for the 32 KiB arena - running without the GUI"); scr_close(); screen_open = 0; return -1; }
    gui_on = 1;
    gui_set_log(gui_log);                                                /* the GUI's one-time notes ("emoji: unknown U+XXXX") go to the probe log */
    notify_load();                                                       /* before the core buffers, so the sample gets its Chip RAM first */
    gui_set_tz(3600);                                                    /* CET; summer time would need +7200 */
    if (!now_unix() && host_now[0] && (unix_base = clockstr_to_unix(host_now)) != 0) unix_base_ms = now_ms();   /* the Amiga clock is unset: host time */
    gui_set_time(now_unix());
    wa_fmt(self_jid, sizeof self_jid, "%s@s.whatsapp.net", creds.jid_user[0] ? creds.jid_user : "0");
    if (creds.jid_user[0]) gui_add_chat(self_jid, T(L_YOU));
    store_start();                                                       /* the chats, names and last lines this device saw */
    seed_chats();                                                        /* the console peer and one chat per session entry */
    gui_conn_set(GUI_CONN_CONNECTING, T(L_KEYS_COMPUTING));   /* UTF-8: gui_set_connection converts to Latin-1 (live run 9 showed "Schl?ssel") */
    gui_redraw_all();
    fast_after_gui = AvailMem(MEMF_FAST);
    wa_fmt(l, sizeof l, "gui: screen + chat interface up in %u ms: %u chats, arena 32 KiB in %s RAM, text %s, Fast RAM %u -> %u bytes free", now_ms() - t0, (uint32_t)gui_chat_count(),
           gui_arena_chip ? "Chip" : "Fast", gui_text_mode() == GUI_TEXT_FAST ? "own renderer" : "OS Text()", fast_before_gui, fast_after_gui);
    log_line(0, l);
    return 0;
}
/* the end of the run stays on the screen for a while (a key ends the wait) */
static void gui_end(int ok, const char *result)
{
    uint32_t t0; char l[64];
    if (!gui_on) return;
    wa_fmt(l, sizeof l, T(L_END_KEY), ok ? T(L_END_DONE) : T(L_END_ABORT));
    gui_conn_set(ok ? GUI_CONN_OFFLINE : GUI_CONN_ERROR, l);
    gui_redraw_dirty();
    (void)result;
    t0 = now_ms();
    while (now_ms() - t0 < 20000) { if (scr_wait_key(25) != SCR_KEY_TIMEOUT) break; gui_tick(); }
    gui_on = 0;
}

/* first start without a seed file: the user's mouse and keys are the only real entropy (docs/RNG.md). 256 events, each a key,
 * a click or a frame in which the mouse counters moved, counted as one bit each; the samples carry the CIA timers, the beam
 * position and the counters at that moment. A few seconds of moving the mouse. */
static void collect_entropy(void)
{
    uint32_t events = 0, t0 = now_ms(), shown = 0xffffffffUL; UWORD lastj = REG16(0xDFF00A); char l[64];
    log_line(0, "rng: no seed file - collecting entropy from the user (mouse and keys, 256 events)");
    while (events < 256) {
        LONG key = scr_wait_key(1); UWORD j = REG16(0xDFF00A);                /* one frame at most */
        if (key != SCR_KEY_TIMEOUT) { entropy_sample((uint32_t)key); events++; }
        if (j != lastj) { lastj = j; entropy_sample(0x4D4F5553UL); events++; }  /* "MOUS": the counters moved */
        if (events / 4 != shown) { shown = events / 4; wa_fmt(l, sizeof l, T(L_ENTROPY), events, 0); gui_conn_set(GUI_CONN_CONNECTING, l); gui_redraw_dirty(); }
    }
    pool_events += events;
    wa_fmt(l, sizeof l, "rng: %u user events in %u ms", events, now_ms() - t0); log_line(0, l);
}

static void consume_nextkeys(void *ctx) { (void)ctx; DeleteFile((STRPTR)TP("tachyon.next")); log_line(0, "keys: tachyon.next consumed (deleted)"); }
static void write_nextkeys(void *ctx)
{
    static uint8_t rec[WA_NEXTKEYS_SIZE]; uint32_t n; BPTR f; (void)ctx;
    if (!(n = wa_nextkeys_write(rec, sizeof rec, &nextkeys))) return;
    f = Open((STRPTR)TP("tachyon.next"), MODE_NEWFILE);
    if (f) { Write(f, rec, n); Close(f); log_line(0, nextkeys.have_es ? "keys: tachyon.next written (key pairs + es for the next start)" : "keys: tachyon.next written (key pairs for the next start)"); }
    else log_line(0, "keys: cannot write tachyon.next");
}

static void write_prekeys(void *ctx)
{
    static uint8_t rec[WA_PREKEYS_MAX_SIZE]; uint32_t n; BPTR f; (void)ctx;
    if (!(n = wa_prekeys_write(rec, sizeof rec, &prekeys))) return;
    f = Open((STRPTR)TP("tachyon.prekeys"), MODE_NEWFILE);
    if (f) { Write(f, rec, n); Close(f); logf1("prekeys: tachyon.prekeys written (%s%u keys)", "", prekeys.n); }
    else log_line(0, "prekeys: cannot write tachyon.prekeys");
}
static void write_creds(void *ctx)
{
    static uint8_t rec[WA_CREDS_SIZE]; BPTR f; (void)ctx;
    if (wa_creds_write(rec, sizeof rec, &creds) != WA_CREDS_SIZE) return;
    f = Open((STRPTR)TP("tachyon.creds"), MODE_NEWFILE);
    if (f) { Write(f, rec, WA_CREDS_SIZE); Close(f); logf1("creds: tachyon.creds written (%s)", creds.paired ? "paired" : "identity only", 0); }
    else log_line(0, "creds: cannot write tachyon.creds");
}

#define QR_TOP 40                     /* first pixel row of the quiet zone */
static void screen_text_line(int row, int pen, const char *s)
{
    scr_fill(0, row, SCR_W, 8, SCR_PAL_BG);
    scr_text(8, row, pen, s);
}
static void show_qr(void *ctx, const char *text, const qr *code, uint32_t valid_ms, uint32_t index, uint32_t count)
{
    int sx, sy, n = code->size, w, h, x, y; char l[96]; uint32_t t0 = now_ms(); (void)ctx; (void)text;
    if (gui_on) { qr_visible = 1; scr_fill(0, 12, SCR_W, SCR_H - 12, SCR_PAL_BG); scr_text(8, 16, SCR_PAL_LTGREY, "WhatsApp am Telefon: Einstellungen > Verknuepfte Geraete > Geraet hinzufuegen, dann diesen Code scannen."); }
    else if (!screen_open) {
        int rc = scr_open();
        if (rc) { logf1("screen: scr_open failed (%u) - the code is only in the log", (const char *)(ULONG)rc, 0); return; }
        screen_open = 1;
        scr_clear(SCR_PAL_BG);
        scr_fill(0, 0, SCR_W, 12, SCR_PAL_DKGREEN);
        scr_text(8, 2, SCR_PAL_WHITE, "Tachyon - WhatsApp fuer den Amiga 500");
        scr_text(SCR_W - 8 - 8 * 13, 2, SCR_PAL_LTGREEN, "Kickstart 1.3");
        scr_text(8, 16, SCR_PAL_LTGREY, "WhatsApp am Telefon: Einstellungen > Verknuepfte Geraete > Geraet hinzufuegen, dann diesen Code scannen.");
    }
    /* PAL hires pixels are ~0.52:1: 8x4 px per module up to 53 modules (V9), 6x3 above (docs/UI.md) */
    if (n <= 53) { sx = 8; sy = 4; } else { sx = 6; sy = 3; }
    w = (n + 8) * sx; h = (n + 8) * sy;
    x = (int)((uint32_t)(SCR_W - w) >> 1); x &= ~7; y = QR_TOP;   /* unsigned: no __divs on the 68000 */
    scr_fill(x, y, w, h, SCR_PAL_WHITE);                                           /* quiet zone, 4 modules */
    scr_bitmap_1bpp_ex(x + 4 * sx, y + 4 * sy, n, n, code->modules, QR_STRIDE, sx, sy, SCR_PAL_BLACK, SCR_PAL_WHITE);
    wa_fmt(l, sizeof l, "Code %u von %u  -  Version %u, %u x %u Module, %ux%u Pixel je Modul", index, count, (uint32_t)code->version, (uint32_t)n, (uint32_t)n, (uint32_t)sx, (uint32_t)sy);
    screen_text_line(SCR_H - 20, SCR_PAL_LTGREY, l);
    wa_fmt(l, sizeof l, "gueltig noch %u s", valid_ms / 1000);
    screen_text_line(SCR_H - 10, SCR_PAL_YELLOW, l); scr_dots = 0;
    wa_fmt(l, sizeof l, "screen: code drawn in %u ms: %u x %u modules at %ux%u px, %u x %u px with quiet zone", now_ms() - t0, (uint32_t)n, (uint32_t)n, (uint32_t)sx, (uint32_t)sy, (uint32_t)w, (uint32_t)h);
    log_line(0, l);
}
static void qr_tick(void *ctx, uint32_t remaining_ms)
{
    static uint32_t last = 0xffffffffUL; uint32_t s = (remaining_ms + 500) / 1000; char l[48]; (void)ctx;
    if (!screen_open || s == last) return;
    last = s;
    wa_fmt(l, sizeof l, "gueltig noch %u s   ", s);
    screen_text_line(SCR_H - 10, s <= 5 ? SCR_PAL_RED : SCR_PAL_YELLOW, l);
}
static void qr_hide(void *ctx, const char *status)
{
    (void)ctx;
    if (!screen_open) return;
    if (gui_on) { qr_visible = 0; gui_conn_set(GUI_CONN_HANDSHAKE, status); gui_redraw_all(); return; }
    scr_fill(0, QR_TOP, SCR_W, SCR_H - QR_TOP - 24, SCR_PAL_BG);
    screen_text_line(SCR_H - 20, SCR_PAL_LTGREEN, status);
    screen_text_line(SCR_H - 10, SCR_PAL_BG, ""); scr_dots = 0;
}

static int io_send(void *ctx, const uint8_t *p, uint32_t n) { (void)ctx; log_flush(); return bsdsock_send(&net, p, n); }   /* the log is on disk before a send can block (live run 28) */
/* the socket read while the GUI is up: the window's IDCMP signal is in the wait's wake mask, so a keypress ends the
 * WaitSelect at once and is echoed before the wait resumes; the wait is also cut into 200-ms slices (stacks without
 * sigmask support), and a tick runs every 200 ms even while data streams in (live runs 6-7b: during the 60-s receive of
 * the offline batch every recv returned data, so no tick ran and typed keys piled up until the stream paused).
 * Polls with timeout 0 pass straight through. */
static int32_t io_recv(void *ctx, uint8_t *p, uint32_t cap, uint32_t timeout_ms)
{
    uint32_t t0, left; (void)ctx;
    if (!gui_on || timeout_ms < 100) return (int32_t)bsdsock_recv(&net, p, cap, timeout_ms);
    net.wake_mask = scr_wake_mask();
    t0 = now_ms(); left = timeout_ms;
    for (;;) {
        /* 200-ms slices; 40 ms while the input line has the focus, so the cursor's fade (16 steps in 0.8 s, d131f06) stays smooth */
        uint32_t lim = gui_focus() == 1 && !gui_help_visible() ? 40 : 200, slice = left < lim ? left : lim, used;
        int32_t r = (int32_t)bsdsock_recv(&net, p, cap, slice);
        gui_fade_tick(now_ms());                                 /* at most one SetRGB4 */
        if (r < 0) return r;
        if (r > 0) { pool_net_samples++; entropy_event((uint32_t)r); if (now_ms() - gui_last_tick >= 200) gui_tick(); return r; }
        gui_tick();                                              /* a key (woken) or the slice's end */
        log_flush();                                             /* the line is idle: write the collected log lines */
        store_idle();                                            /* and the store's pending appends / chat records */
        notify_idle();
        if (outq_pushed != outq_woken) { outq_woken = outq_pushed; return 0; }   /* a line was typed: back to the core once, so the chat loop sends it
                                                                                  * before its next wait (outside the chat loop the core just waits again) */
        used = now_ms() - t0;
        if (used >= timeout_ms) return 0;
        left = timeout_ms - used;
    }
}
static int io_reconnect(void *ctx) { (void)ctx; return bsdsock_connect(&net, wa_addr, 443); }

static void finish(void)
{
    BPTR done;
    vb_stop();   /* before anything else: the server's code and counter die with the program */
    if (stack_reserve) { FreeMem(stack_reserve, stack_reserve_n); stack_reserve = 0; }
    if (pool_net_samples) { char l[96]; wa_fmt(l, sizeof l, "rng: %u packet timings and %u events mixed into the pool, %u reseeds", pool_net_samples, pool_events, pool_reseeds); log_line(0, l); }
    write_seed_file("end of the run");
    store_idle();
    notify_idle();                                                       /* a write that ended during the last computation is logged, not "in flight" */
    if (notify_inflight) { char l[64]; wa_fmt(l, sizeof l, "sound: a write is still in flight at exit (%u ms)", now_ms() - notify_t0, 0); log_line(0, l); }
    else if (notify_plays) { char l[64]; wa_fmt(l, sizeof l, "sound: %u notifications played, last io_Error %u", (uint32_t)notify_plays, (uint32_t)snd_last_error()); log_line(0, l); }
    snd_close();
    if (screen_open) { scr_close(); screen_open = 0; }
    if (gui_arena) { FreeMem(gui_arena, GUI_ARENA_SIZE); gui_arena = 0; }
    bsdsock_close(&net);
    gui_on = 0; log_flush();
    if (logfile) Close(logfile);
    chip_free_all();
    if (owncon) { Close(owncon); owncon = 0; con = 0; }
    done = Open((STRPTR)TP("done"), MODE_NEWFILE);
    if (done) Close(done);
    CloseLibrary((struct Library *)DOSBase);
}

int main(void)
{
    static wa_probe_io io; static uint8_t seed[64], small[64], ncache[96], tcache[X509_CACHE_FILE_MAX]; static char nowstr[16], waip[20];
    uint32_t t_conn, t_dns, t_prep, gap_ms = 0, tries;
    LONG n; int clock_ok, host_time_used = 0;
    char addr[16];

    SysBase = *(struct ExecBase **)4L;
    DOSBase = (struct DosLibrary *)OpenLibrary((STRPTR)"dos.library", 0);
    if (!DOSBase) return 20;
    tdir_detect(); lang_load();                                         /* the language file lives next to the other files */
    con = Output();
    if (!con || !IsInteractive(con)) { owncon = Open((STRPTR)"CON:0/11/640/245/Tachyon - Protokoll", MODE_NEWFILE); if (owncon) con = owncon; }
    logfile = Open((STRPTR)TP("result.txt"), MODE_NEWFILE);
    vb_start(); tick0 = ticks_now();
    out("Tachyon WhatsApp probe on the A500: bsdsocket.library -> TLS 1.3 -> WebSocket -> Noise XX\n");
    if (con) Write(con, (APTR)T(L_CONSOLE_HINT), str_len(T(L_CONSOLE_HINT)));     /* the language was read by lang_load() */

    /* inputs */
    rng_pool_init(&pool); entropy_sample(0x53545254UL);                /* "STRT": the timers and the beam at program start */
    n = read_file(TP("seed.bin"), seed, 64);
    if (n >= 32) { rng_add(&pool, seed, (uint32_t)n); have_seed_file = 1; logf1("rng: seed file seed.bin loaded (%s%u bytes) and mixed into the pool", "", (uint32_t)n); }
    else log_line(0, "rng: no seed.bin - entropy must come from the user before the first key");
    clock_ok = clock_string(nowstr);
    if (clock_ok) logf1("clock: Amiga time %s", nowstr, 0);
    else {
        n = read_file(TP("now.txt"), small, 15);
        if (n == 15) { int i; for (i = 0; i < 15; i++) nowstr[i] = (char)small[i]; nowstr[15] = 0; host_time_used = 1; logf1("clock: Amiga clock not set, using host time %s from now.txt", nowstr, 0); }
        else { nowstr[0] = 0; log_line(0, "clock: no time source, certificate validity period not checked"); }
    }
    n = read_file(TP("waip.txt"), small, 19); if (n > 0) { int i; for (i = 0; i < n && small[i] > ' '; i++) waip[i] = (char)small[i]; waip[i] = 0; } else waip[0] = 0;
    n = read_file(TP("gap.txt"), small, 8); if (n > 0) { int i; for (i = 0; i < n && small[i] >= '0' && small[i] <= '9'; i++) gap_ms = gap_ms * 10 + (uint32_t)(small[i] - '0'); gap_ms *= 1000; }

    io.ctx = 0; io.send = io_send; io.recv = io_recv; io.reconnect = io_reconnect; io.now_ms = now_ms; io.log = log_line; io.alloc = chip_alloc;
    io.host = "web.whatsapp.com"; io.now = nowstr[0] ? nowstr : 0; io.seed = seed; io.seed_len = 64;
    io.gap_ms = gap_ms; io.tunnel = 0; io.use_cache = 0; io.debug = 0; io.hold_ms = 0;
    n = read_file(TP("noisecache.bin"), ncache, 96);
    io.noise_cache_in = n >= 32 ? ncache : 0; io.noise_leaf_cache_in = n >= 64 ? ncache + 32 : 0; io.noise_static_in = n == 96 ? ncache + 64 : 0;
    log_line(0, io.noise_static_in ? "noise: certificate cache loaded from noisecache.bin (intermediate + leaf + server static)" : io.noise_leaf_cache_in ? "noise: certificate cache loaded from noisecache.bin (intermediate + leaf)" : io.noise_cache_in ? "noise: certificate cache loaded from noisecache.bin (intermediate)" : "noise: certificate cache empty (no noisecache.bin)");
    n = read_file(TP("tlscache.bin"), tcache, sizeof tcache);
    if (n > 0) { io.tls_cache_in = tcache; io.tls_cache_in_len = (uint32_t)n; }
    log_line(0, n > 0 ? "tls: certificate cache loaded from tlscache.bin" : "tls: certificate cache empty (no tlscache.bin)");
    pair_mode = read_file(TP("probe.txt"), small, 4) < 0;             /* the chat client unless probe.txt asks for the bare probe */
    io.mode = pair_mode ? WA_MODE_PAIR : WA_MODE_PROBE;
    if (pair_mode) {
        static uint8_t rec[WA_CREDS_SIZE + 1];
        io.creds = &creds; io.creds_loaded = 0; io.qr_mask = 2;        /* fixed mask: ~2 s less per code on the 68000 */
        io.show_qr = show_qr; io.qr_tick = qr_tick; io.qr_hide = qr_hide; io.save_creds = write_creds;
        n = read_file(TP("tachyon.creds"), rec, sizeof rec);
        if (n > 0) {
            if (!wa_creds_read(&creds, rec, (uint32_t)n)) { out("RESULT: tachyon.creds is not a valid record - refusing to continue (delete it to pair anew)\n"); finish(); return 10; }
            io.creds_loaded = 1;
            log_line(0, creds.paired ? "creds: tachyon.creds loaded: paired, will log in (identity check skipped on the 68000: 20 s)" : "creds: tachyon.creds loaded: identity only, will pair");
        } else log_line(0, "creds: no tachyon.creds: a new identity will be generated, QR pairing follows");
        /* one-time prekeys: a batch of 10 (33 s before the connection), uploaded after <success> when the server runs low */
        {   static uint8_t prec[WA_PREKEYS_MAX_SIZE + 1];
            io.prekeys = &prekeys; io.prekeys_loaded = 0; io.prekeys_wanted = 10; io.save_prekeys = write_prekeys; io.linger_ms = 10000;
            /* key material for the next start (SYS:tachyon.next): consumed before use, recomputed while online */
            io.nextkeys = &nextkeys; io.nextkeys_loaded = 0; io.precompute_next = 1; io.consume_nextkeys = consume_nextkeys; io.save_nextkeys = write_nextkeys;
            {   static uint8_t nrec[WA_NEXTKEYS_SIZE + 1]; LONG nn = read_file(TP("tachyon.next"), nrec, sizeof nrec);
                if (nn > 0 && wa_nextkeys_read(&nextkeys, nrec, (uint32_t)nn)) { io.nextkeys_loaded = 1; log_line(0, nextkeys.have_es ? "keys: tachyon.next loaded (key pairs + es for this connection)" : "keys: tachyon.next loaded (key pairs for this connection)"); }
                else if (nn > 0) { log_line(0, "keys: tachyon.next is not a valid record, ignored and deleted"); DeleteFile((STRPTR)TP("tachyon.next")); }
            }
            n = read_file(TP("tachyon.prekeys"), prec, sizeof prec);
            if (n > 0) {
                if (!wa_prekeys_read(&prekeys, prec, (uint32_t)n)) { out("RESULT: tachyon.prekeys is not a valid record - refusing to continue (delete it for a new batch)\n"); finish(); return 10; }
                io.prekeys_loaded = 1;
                logf1("prekeys: tachyon.prekeys loaded: %s%u keys", "", prekeys.n);
            }
        }
        /* Signal sessions and the interim chat (docs/SIGNAL.md) */
        {   static uint8_t ctext[300];
            sessions = (sig_store *)chip_alloc(0, sizeof(sig_store)); sessions_rec = (uint8_t *)chip_alloc(0, SIG_STORE_MAX_SIZE + 1);
            if (!sessions || !sessions_rec) { out("RESULT: no Chip RAM for the session store\n"); finish(); return 10; }
            io.sessions = sessions; io.sessions_loaded = 0; io.save_sessions = write_sessions; io.chat_recv = chat_recv;
            n = read_file(TP("tachyon.sessions"), sessions_rec, SIG_STORE_MAX_SIZE + 1);
            if (n <= 0) n = read_file(TP("tachyon.sessions.tmp"), sessions_rec, SIG_STORE_MAX_SIZE + 1);      /* a crash between the write and the rename */
            if (n > 0) {
                if (!sig_store_read(sessions, sessions_rec, (uint32_t)n)) { out("RESULT: tachyon.sessions is not a valid record - refusing to continue (delete it to start without sessions)\n"); finish(); return 10; }
                io.sessions_loaded = 1;
                logf1("sessions: tachyon.sessions loaded: %s%u sessions", "", sessions->n);
            }
            n = read_file(TP("chat.txt"), ctext, sizeof ctext - 1);
            if (n > 0) {
                uint32_t i = 0, k = 0, secs = 0;
                while (i < (uint32_t)n && ctext[i] != '\n' && k < sizeof chat_peer - 1) chat_peer[k++] = (char)ctext[i++];
                chat_peer[k] = 0; if (i < (uint32_t)n) i++;
                k = 0;
                while (i < (uint32_t)n && ctext[i] != '\n' && k < sizeof chat_text - 1) chat_text[k++] = (char)ctext[i++];
                chat_text[k] = 0; if (i < (uint32_t)n) i++;
                while (i < (uint32_t)n && ctext[i] >= '0' && ctext[i] <= '9') secs = secs * 10 + (uint32_t)(ctext[i++] - '0');
                if (chat_peer[0]) {
                    io.chat_user = chat_peer; io.chat_device = 0; io.chat_lid = 0; io.chat_send = chat_text[0] ? chat_text : 0; io.chat_input = chat_input;
                    io.linger_ms = (secs ? secs : 180) * 1000;
                    logf1("chat: peer %s (the phone), online for %u s after <active/>; type a line + Return in this window to send it", chat_peer, io.linger_ms / 1000);
                    if (chat_text[0]) logf1("chat: one text queued for after <active/>: \"%s\"", chat_text, 0);
                }
            }
        }
    }

    /* the chat interface (pair/login mode): screen and GUI before the key computation; the core reports into it */
    host_now = nowstr;
    if (pair_mode && gui_start() == 0) {
        io.on_state = on_state; io.on_time = on_time; io.on_text = on_text; io.on_own_text = on_own_text; io.on_sent = on_sent; io.on_ack = on_ack; io.chat_input_to = chat_input_to;
        if (!chat_peer[0]) io.linger_ms = 86400000UL;                   /* no scripted chat: online until the user quits (Esc Esc, Amiga-Q) */
    }
    {   /* Tachyon:ready: StartTachyon (WaitReady) holds the stack back until we are loaded and on screen. TheWire13 sizes its
         * pools from what is free when it starts: before we are loaded it takes everything (seen: 37 KB Fast left for us),
         * after our receive buffers it finds nothing and crashes ("Software error - task held"). Between the two - the
         * 460 KB program resident, the big buffers not yet allocated - is the order of all live runs (NETWORK.md 6).
         * The reserve: the stack leaves nothing at all ("Unable to load echo: insufficient free store" for a 1 KB command
         * after it), so we hold 128 KB until it answers and free them for mini_ntp and the rest of StartTachyon. */
        /* Fast RAM only, and only what the stack can spare: a MEMF_PUBLIC reserve on the 2 MiB machine (62 KB Fast free)
         * came out of Chip RAM and the receive buffers then failed (live run 31, "no memory for the receive buffers"). */
        ULONG n, fast_free = AvailMem(MEMF_FAST | MEMF_LARGEST);
        for (n = STACK_RESERVE; n >= 16UL * 1024UL && !stack_reserve; n >>= 1)
            if (fast_free >= n + STACK_KEEP && (stack_reserve = AllocMem(n, MEMF_FAST)) != 0) stack_reserve_n = n;
        { char l[96]; wa_fmt(l, sizeof l, "mem: stack reserve %u KB of Fast RAM (%u KB were free)", (uint32_t)stack_reserve_n / 1024, (uint32_t)fast_free / 1024); log_line(0, l); }
        BPTR r = Open((STRPTR)TP("ready"), MODE_NEWFILE); if (r) { Write(r, (APTR)"ok\n", 3); Close(r); }
    }
    /* the DRBG seed: the pool (seed file + start samples) when a seed file was there, else the user's mouse and keys first
     * (docs/RNG.md: the quartz-derived timers alone are no entropy; a human is). The seed file is written at once. */
    if (!have_seed_file && !gui_on) { out("RESULT: seed.bin missing and no screen to collect entropy on\n"); finish(); return 10; }
    if (!have_seed_file) collect_entropy();
    { hmac_drbg d; rng_seed_drbg(&pool, &d); drbg_generate(&d, seed, 64); }
    io.seed = seed; io.seed_len = 64;

    /* offline part first: the three X25519 key pairs (~10 s on the 68000) while the stack starts in parallel */
    t_prep = now_ms();
    crypto_yield_hook = progress_tick; prog_last = now_ms();     /* dots while computing; the heartbeat chains to it */
    if (!wa_probe_prepare(&io)) { out(io.result); out("\n"); gui_end(0, io.result); finish(); return 10; }
    t_prep = now_ms() - t_prep;
    { char l[120]; wa_fmt(l, sizeof l, "mem: after the buffers (%u Chip blocks, staging %u KB): Chip %u KB free, Fast %u KB free (before the stack starts)", (uint32_t)chip_n, chip_n ? (uint32_t)chip_sizes[chip_n - 1] / 1024 : 0, (uint32_t)AvailMem(MEMF_CHIP) / 1024, (uint32_t)AvailMem(MEMF_FAST) / 1024); log_line(0, l); }
    if (gui_on) { gui_conn_set(GUI_CONN_CONNECTING, T(L_WAIT_STACK)); gui_tick(); }

    /* the stack: TheWire13 is started by the Startup-Sequence just after us and needs a few seconds. Its bsdsocket.library
     * is a 19 KB DISK library (LIBS:, expunged again when memory runs short), so OpenLibrary needs memory: the reserve is
     * freed as soon as the stack's public port exists - i.e. after it sized its pools - and before the first OpenLibrary
     * (with the reserve still held, 0 KB Fast + 18 KB Chip, the library could not load for 60 s while the stack ran). */
    for (tries = 0; tries < 120; tries++) {
        if (stack_reserve && FindPort((STRPTR)"amitcp13.stack")) { FreeMem(stack_reserve, stack_reserve_n); stack_reserve = 0; log_line(0, "mem: stack port seen, reserve freed for bsdsocket.library and mini_ntp"); }
        if (!stack_reserve && bsdsock_open(&net)) { if (bsdsock_stack_ready(&net)) break; bsdsock_close(&net); }
        Delay(25); gui_tick();
    }
    if (!net.base) { log_line(0, "net: bsdsocket.library did not open within 60 s - is the TCP/IP stack running?"); out("RESULT: no bsdsocket.library\n"); gui_end(0, "no stack"); finish(); return 10; }
    logf1("net: bsdsocket.library v%u open, stack answers (socket() ok) after %u tries", (const char *)(ULONG)net.base->lib_Version, tries + 1);
    if (stack_reserve) { FreeMem(stack_reserve, stack_reserve_n); stack_reserve = 0; }
    {   /* Tachyon:netready: StartTachyon (WaitReady) may run mini_ntp now - the reserve is free again */
        BPTR r = Open((STRPTR)TP("netready"), MODE_NEWFILE); if (r) { Write(r, (APTR)"ok\n", 3); Close(r); }
    }
    {   /* now.txt is written only by tools/run-fsuae-net.sh, which runs no mini_ntp: the wait below would always run out
         * (A1200 with Fast RAM and Kickstart 3.1, live run 36: 30 s lost before the DNS lookup) */
        struct Process *pr = (struct Process *)FindTask(0); APTR oldwin = pr->pr_WindowPtr; BPTR l; pr->pr_WindowPtr = (APTR)-1;
        if ((l = Lock((STRPTR)TP("now.txt"), SHARED_LOCK)) != 0) { UnLock(l); host_time_used = 1; }
        pr->pr_WindowPtr = oldwin;
    }
    if (!host_time_used) {
        /* StartTachyon deletes ntp.done, starts us, the stack and then mini_ntp, and writes ntp.done when mini_ntp has
         * returned (ntp.log itself exists, empty, while mini_ntp still runs). Wait for it, up to 20 s, even when the clock
         * already looked plausible: FS-UAE sets the Amiga clock to the host's LOCAL time, we count in UTC, and the first
         * start went online with +1 h. */
        uint32_t t0 = now_ms(); int ntp_done = 0; BPTR l;
        if (gui_on) { gui_conn_set(GUI_CONN_CONNECTING, T(L_WAIT_CLOCK)); gui_tick(); }
        while (now_ms() - t0 < 30000) {                                /* mini_ntp took 12 s in the test runs (DNS + NTP) */
            struct Process *pr = (struct Process *)FindTask(0); APTR oldwin = pr->pr_WindowPtr; pr->pr_WindowPtr = (APTR)-1;
            l = Lock((STRPTR)TP("ntp.done"), SHARED_LOCK); pr->pr_WindowPtr = oldwin;
            if (l) { UnLock(l); ntp_done = 1; break; }
            Delay(25); gui_tick(); entropy_sample(0x434C4B20UL);
        }
        clock_ok = clock_string(nowstr); io.now = clock_ok ? nowstr : 0;
        {   char l2[120];
            if (ntp_done) wa_fmt(l2, sizeof l2, "clock: mini_ntp done after %u ms, Amiga clock now %s", now_ms() - t0, clock_ok ? nowstr : "still not set");
            else wa_fmt(l2, sizeof l2, "clock: no ntp.done after 30 s - %s", clock_ok ? "going on with the start time" : "no time, certificate validity period not checked this run");
            log_line(0, l2);
        }
    }
    write_seed_file("stack up");                                       /* a crash later leaves a usable seed for the next start */
    if (read_file(TP("offline.txt"), small, 4) >= 0) {
        log_line(0, "offline: offline.txt present - stopping before the DNS lookup, no connection made");
        wa_fmt(aline, sizeof aline, "RESULT: offline test - screen %s, stack up after %u tries, clock %s\n", gui_on ? "up" : "off", tries + 1, clock_ok ? nowstr : "not set");
        out(aline);
        if (gui_on) { gui_conn_set(GUI_CONN_OFFLINE, T(L_OFFLINE_TEST)); gui_tick(); Delay(250); }
        gui_end(1, "offline"); finish(); return 0;
    }
    t_dns = now_ms();
    if (gui_on) { gui_conn_set(GUI_CONN_CONNECTING, T(L_DNS)); gui_tick(); }
    if (!bsdsock_resolve(&net, "web.whatsapp.com", waip[0] ? waip : 0, &wa_addr)) {
        logf1("net: %s failed, errno %u, and no waip.txt fallback", net.fail ? net.fail : "resolve", (uint32_t)net.err);
        out("RESULT: name resolution failed\n"); gui_end(0, "dns"); finish(); return 10;
    }
    t_dns = now_ms() - t_dns;
    bsdsock_ntoa(wa_addr, addr);
    logf1("dns: web.whatsapp.com -> %s in %u ms", addr, t_dns);
    t_conn = now_ms();
    if (gui_on) { char l[48]; wa_fmt(l, sizeof l, T(L_TCP_TO), addr); gui_conn_set(GUI_CONN_CONNECTING, l); gui_tick(); }
    if (!bsdsock_connect(&net, wa_addr, 443)) {
        logf1("tcp: %s failed, errno %u", net.fail ? net.fail : "connect", (uint32_t)net.err);
        out("RESULT: TCP connect failed\n"); gui_end(0, "tcp"); finish(); return 10;
    }
    t_conn = now_ms() - t_conn;
    logf1("tcp: connected to %s:443 in %u ms", addr, t_conn);

    {
        int ok = wa_probe_run(&io);
        if (net.fail) logf1("net: last failed socket call %s, errno %u", net.fail, (uint32_t)net.err);   /* also when the core closed the stream itself (a failed send inside the offline batch, live run 6) */
        if (ok && io.noise_cache_valid) {
            BPTR cf = Open((STRPTR)TP("noisecache.bin"), MODE_NEWFILE);
            if (cf) { Write(cf, io.noise_cache_fp, 32); if (io.noise_leaf_valid) { Write(cf, io.noise_leaf_fp, 32); if (io.noise_static_valid) Write(cf, io.noise_static_out, 32); } Close(cf); log_line(0, io.noise_static_valid ? "noise: certificate cache (intermediate + leaf + server static) written to noisecache.bin" : io.noise_leaf_valid ? "noise: certificate cache (intermediate + leaf) written to noisecache.bin" : "noise: certificate cache fingerprint written to noisecache.bin"); }
            if (io.tls_cache_out_len) { BPTR tf = Open((STRPTR)TP("tlscache.bin"), MODE_NEWFILE); if (tf) { Write(tf, io.tls_cache_out, io.tls_cache_out_len); Close(tf); log_line(0, "tls: certificate cache written to tlscache.bin"); } }
        }
        wa_fmt(aline, sizeof aline, "TIMING: keys %u ms (tls %u + noise %u, before connect), dns %u ms, tcp connect %u ms, tls %u ms, ws %u ms, server hello %u ms, client finish %u ms, accepted %u ms (ms since connect, %u pongs%s)\n",
               t_prep, io.t_tls_key, io.t_noise_keys, t_dns, t_conn, io.t_tls, io.t_ws, io.t_hello, io.t_finish, io.t_accepted, io.pongs, io.noise_cert_cached ? ", Noise cert cache hit" : "");
        out(aline);
        if (pair_mode) {
            wa_fmt(aline, sizeof aline, "PAIRING: codes shown %u, first code at %u ms, pair-success at %u ms, verify %u ms, sign %u ms, pair-device-sign at %u ms, stream:error 515 at %u ms, login connect at %u ms, login success at %u ms\n",
                   io.qr_shown, io.t_qr_shown, io.t_pair_success, io.d_verify, io.d_sign, io.t_sign_sent, io.t_515, io.t_login_connect, io.t_login_accepted);
            out(aline);
            wa_fmt(aline, sizeof aline, "LOGIN: server prekeys %u, uploaded %u, active %d at %u ms, stanzas %u, acks %u, messages %u, prekey generation %u ms\n",
                   io.server_prekeys, io.prekeys_uploaded, io.active_set, io.t_active, io.frames_after_login, io.acks_sent, io.messages_seen, io.d_prekeys);
            out(aline);
            wa_fmt(aline, sizeof aline, "MESSAGES: sent %u (server ack at %u ms, peer receipt at %u ms), received %u (last at %u ms), undecryptable %u, receipts %u, sessions started %u (last X3DH %u ms), encrypt %u ms, decrypt %u ms\n",
                   io.msgs_sent, io.t_msg_ack, io.t_msg_receipt, io.msgs_received, io.t_msg_received, io.msgs_failed, io.receipts_sent, io.sessions_started, io.d_session, io.d_encrypt, io.d_decrypt);
            out(aline);
            if (io.prekeys_loaded) write_prekeys(0);
            if (io.creds_loaded) write_creds(0);
        }
        if (gui_on) {
            struct gui_stats st; gui_stats(&st);
            wa_fmt(aline, sizeof aline, "GUI: %u ticks, %u ms average, %u ms max, %u over 100 ms; %u chats, %u messages (%u dropped), %u rows drawn, %u scrolls; arena in %s RAM, Fast RAM %u free after init\n",
                   gui_ticks, gui_ticks ? gui_tick_sum / gui_ticks : 0, gui_tick_max, gui_slow_ticks, (uint32_t)st.chats, (uint32_t)st.msgs, st.dropped, st.rows_drawn, st.scrolls, gui_arena_chip ? "Chip" : "Fast", fast_after_gui);
            out(aline);
        }
        out(io.result); out("\n");
        gui_end(ok, io.result);
        finish();
        return ok ? 0 : 5;
    }
}
