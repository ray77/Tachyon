/*
 * Tachyon - chat interface (ui/gui.h): model and view.
 *
 * Screen layout (80 columns x 256 rows, cell = 8x8 Topaz; see docs/UI.md "Client-Oberfläche"):
 *   y 0..11    header: "Tachyon", the open chat, connection state
 *   y 14..237  left: chat list, 14 entries of 2 rows (name + time, preview + unread badge), 20 columns
 *   y 238..245 left: scroll indicators of the list
 *   y 16..215  right (columns 22..78): conversation, 25 rows of bubbles (incoming left, own right, footer with
 *              time and status tick), date separators
 *   y 223..243 right: input box, two rows of 55 columns (a window on the line, scrolls horizontally)
 *   y 246..255 status line: connection detail, key hints, clock
 *
 * Drawing: every region is composed into a row of cells (char, fg, bg) and painted in runs of equal pens, either
 * by ui/ftext.c straight into the planes (GUI_TEXT_FAST) or by scr_text_bg/scr_fill (GUI_TEXT_OS). Only dirty
 * regions are painted: the conversation keeps the row table it painted last and repaints rows whose content
 * changed; when the new table is the old one shifted up (a new message) the pane is scrolled (ScrollRaster or CPU)
 * and only the new rows are painted.
 *
 * Message store: the arena is split into descriptors (16 bytes each, a quarter of the arena) and a text ring.
 * Both are FIFO: when either is full the oldest message of the store is dropped. Texts are kept as UTF-8 as
 * received and converted to Latin-1 for display (umlauts direct, typographic quotes/dashes to ASCII, a few emoji
 * to ASCII faces, everything else '?'); the input line is Latin-1 (scr_wait_key) and is encoded to UTF-8 when sent.
 */
#include "gui.h"
#include "screen.h"
#include "font8.h"
#include "ftext.h"
#include "emoji16.h"              /* generated: 16x8 emoji glyphs + code point map (tools/emoji16_gen.py) */
#include "lang.h"                 /* every visible text, English and German */

/* ---- geometry ----------------------------------------------------------------------------------------- */
#define COLS        80
#define HDR_H       12
#define HDR_TEXT_Y  2
#define LIST_COLS   20
#define LIST_Y0     14
#define LIST_ENTRY_H 16
#define LIST_VISIBLE 14
#define LIST_FOOT_Y 238
#define GAP_COL     20              /* columns 20, 21: gap between the panes */
#define CONV_COL    22
#define CONV_COLS   57              /* columns 22..78, column 79 is the right margin */
#define CONV_Y0     16
#define CONV_ROWS   25              /* rows at 8 px; 20 rows of 10 px with the bubble padding (conv_rows, row_h) */
#define CONV_H      200
#define BUBBLE_MAX  46              /* bubble width in cells incl. the padding cells */
#define WRAP_W      (BUBBLE_MAX - 2)
#define INPUT_Y0    223
#define INPUT_H     21
#define INPUT_ROW1  225
#define INPUT_ROW2  233
#define INPUT_COL   23
#define INPUT_COLS  55
#define INPUT_WIN   (2 * INPUT_COLS)
#define STATUS_Y    246
#define STATUS_TEXT_Y 247

/* ---- pens (gui_palette below) ------------------------------------------------------------------------- */
#define P_BLACK  0
#define P_BG     1                  /* conversation background */
#define P_WHITE  2
#define P_GREEN  3                  /* accent: title, unread badge, online */
#define P_OWN    4                  /* own bubble */
#define P_PANEL  5                  /* header, status line, date pill */
#define P_LTGREY 6                  /* secondary text */
#define P_GREY   7                  /* time stamps, hints */
#define P_LIST   8                  /* chat list background */
#define P_RED    9
#define P_YELLOW 10
#define P_BLUE   11                 /* read ticks */
#define P_SEL    5                  /* selected chat, help box: shares the header's pen since 2026-11-28 (0x234 -> 0x223) */
#define P_CURSOR 12                 /* input cursor block; the only animated pen (gui_fade_tick) */
#define P_AA_OWN 13                 /* antialias pixel between own bubble and background (was orange, unused) */
#define P_IN     14                 /* incoming bubble (gui_set_incoming_look) */
#define P_INPUT  15                 /* input box */

static UWORD gui_palette[16] = {    /* entry P_IN is runtime-settable */
    0x000, 0x011, 0xEEE, 0x2D6, 0x054, 0x223, 0xACB, 0x89A,
    0x112, 0xE55, 0xED5, 0x5BE, 0x123, 0x033, 0x335, 0x123   /* 12: cursor, starts dark = input box; 14: incoming bubble 0x335 (user's pick 2026-11-28) */
};

/* ---- model ---------------------------------------------------------------------------------------------- */
struct gui_msg {                    /* 16 bytes */
    ULONG id;
    ULONG ts;
    UWORD toff, tlen;
    UBYTE chat, flags;              /* flags: bit 0 from_me, bits 1..3 status */
    UBYTE hh, mm;
};
#define MF_FROM_ME 0x01
#define MF_STATUS(f) (((f) >> 1) & 7)
#define MF_MAKE(from_me, st) ((UBYTE)(((from_me) ? 1 : 0) | ((st) << 1)))

struct gui_chat {
    char  jid[GUI_JID_MAX];
    UBYTE name[GUI_NAME_MAX + 1];
    UBYTE name_len;
    UBYTE used, dirty;
    UWORD unread, count;
    ULONG last_ts;                  /* order key */
    UBYTE last_hh, last_mm;
    UBYTE prev[16];                 /* preview: first characters of the last message, Latin-1 */
    UBYTE prev_len, prev_from_me, prev_status;
    ULONG prev_id;
};

static struct gui_msg *slots;
static UWORD  nslots, mhead, mcount;
static UBYTE *tring;
static ULONG  tcap, thead, ttail;
static ULONG  next_id = 1, dropped;

static struct gui_chat chats[GUI_MAX_CHATS];
static UBYTE  order[GUI_MAX_CHATS];
static int    nchats, cur_chat = -1;

static int    conn_state = GUI_CONN_OFFLINE;
static UBYTE  conn_detail[40];
static int    conn_detail_len;
static int    clk_hh = -1, clk_mm;
static LONG   tz_east;
static ULONG  today_day;            /* days since 1970 of "today" in local time, 0 = unknown */

/* ---- view state ------------------------------------------------------------------------------------------ */
static int    text_mode = GUI_TEXT_FAST, scroll_mode = GUI_SCROLL_BLIT, last_scrolled;
static int    focus;                /* 0 list, 1 input */
static int    help_open, help_dirty, esc_armed, insert_mode = 1;
static int    newchat;              /* F3: the input line takes a phone number for a new chat (GUI_ACT_NEW_CHAT) */
#define FADE_STEPS  16              /* cursor fade (gui_fade_tick): ramp steps, ms up / bright / down / dark */
#define FADE_UP     800UL
#define FADE_HOLD   200UL
#define FADE_DOWN   800UL
#define FADE_REST   200UL
#define FADE_PERIOD (FADE_UP + FADE_HOLD + FADE_DOWN + FADE_REST)
static ULONG  fade_phase = FADE_UP, fade_last_ms;
static UWORD  fade_rgb = 0x123;
static int    fade_level;
static int    wipe_ask;             /* the help shows "Alle Chats l\xF6schen? ... J = ja" and waits for the answer */
static int    hdr_dirty, list_dirty_all, conv_dirty, input_dirty, status_dirty;
static int    conv_full;            /* the conversation needs a full layout (status/day/scroll changed, rows dropped) */
static int    list_top, conv_scroll;
static ULONG  rows_drawn, scroll_count;
static int    bub_radius = 4, bub_tail_len = 8, bub_tail_rows = 4, bub_tail_top = 1;   /* gui_set_bubble_style: the chosen look */
static int    bub_pad = 1, bub_aa = 1, conv_rows = CONV_H / 10, row_h = 10;              /* gui_set_bubble_look: 1 px air, antialias */
static UBYTE  tail_masks[8];        /* tail rows from the tip, pixels next to the bubble for the left tail */

static UBYTE  input[GUI_INPUT_MAX + 1];
static int    input_len, cursor, input_win;
static UBYTE  outgoing[GUI_INPUT_MAX + 1];
static int    outgoing_len, action_chat = -1;

struct row {
    ULONG id;                       /* message id, 0 none */
    ULONG day;                      /* date separator: the day */
    UWORD start, len;               /* text line within the converted text */
    UBYTE kind;                     /* 0 empty, 1 text, 2 date separator, 3 footer only, 0xFF invalid */
    UBYTE ln;
    UBYTE b0, bw;                   /* bubble: first column (pane relative) and width in cells */
    UBYTE flags;                    /* ROW_* */
    UBYTE st;                       /* message status (footer) */
};
#define ROW_FROM_ME 0x01
#define ROW_FOOTER  0x02
#define ROW_FIRST   0x04
static struct row rows_old[CONV_ROWS], rows_new[CONV_ROWS];

static UBYTE  conv_buf[GUI_TEXT_MAX + 4];
static int    conv_len;
static ULONG  conv_id;              /* message whose Latin-1 text is in conv_buf */

/* one composed cell row */
static UBYTE  cell_ch[COLS], cell_fg[COLS], cell_bg[COLS], cell_st[COLS];

/* ---- small helpers ----------------------------------------------------------------------------------------- */
static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void bzero_(void *p, ULONG n) { UBYTE *b = (UBYTE *)p; while (n--) *b++ = 0; }
static void bcopy_(void *d, const void *s, ULONG n)
{
    UBYTE *dd = (UBYTE *)d; const UBYTE *ss = (const UBYTE *)s;
    if (n >= 16 && (((ULONG)dd ^ (ULONG)ss) & 3) == 0) {          /* same alignment: longs (the shadow rows, 174 bytes) */
        while ((ULONG)dd & 3) { *dd++ = *ss++; n--; }
        while (n >= 4) { *(ULONG *)dd = *(const ULONG *)ss; dd += 4; ss += 4; n -= 4; }
    }
    while (n--) *dd++ = *ss++;
}
static int streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }

static struct gui_msg *slot_at(UWORD i)          /* i-th oldest message */
{
    ULONG k = (ULONG)mhead + i;
    if (k >= nslots) k -= nslots;
    return &slots[k];
}

static void put_dec(UBYTE *d, ULONG v, int width)  /* right-aligned, zero padded when width > 0 */
{
    UBYTE b[12]; int i = 0, j;
    do { b[i++] = (UBYTE)('0' + v % 10); v /= 10; } while (v);
    for (j = i; j < width; j++) d[width - 1 - j] = '0';
    for (j = 0; j < i; j++) d[(width > i ? width : i) - 1 - j] = b[j];
}
static int dec_len(ULONG v) { int n = 1; while (v >= 10) { v /= 10; n++; } return n; }

static void local_hm(ULONG ts, UBYTE *hh, UBYTE *mm)
{
    ULONG t = ts + (ULONG)tz_east, s = t % 86400UL;
    *hh = (UBYTE)(s / 3600UL); *mm = (UBYTE)((s % 3600UL) / 60UL);
}
static ULONG local_day(ULONG ts) { return (ts + (ULONG)tz_east) / 86400UL; }

/* civil date from days since 1970-01-01 (unsigned variant of the days-from-civil inverse) */
static void civil(ULONG days, ULONG *y, ULONG *m, ULONG *d)
{
    ULONG z = days + 719468UL, era = z / 146097UL, doe = z - era * 146097UL;
    ULONG yoe = (doe - doe / 1460UL + doe / 36524UL - doe / 146096UL) / 365UL;
    ULONG doy = doe - (365UL * yoe + yoe / 4UL - yoe / 100UL);
    ULONG mp = (5UL * doy + 2UL) / 153UL;
    *d = doy - (153UL * mp + 2UL) / 5UL + 1UL;
    *m = mp < 10UL ? mp + 3UL : mp - 9UL;
    *y = yoe + era * 400UL + (*m <= 2UL ? 1UL : 0UL);
}

/* ---- UTF-8 <-> Latin-1 -------------------------------------------------------------------------------------- */
/* Emoji are two cells wide (16x8 glyphs from ui/emoji16.h) and travel through the Latin-1 text as a two-byte code
 * in the C1 range, which real text never contains: 0x90 | (index >> 4), 0x80 | (index & 15). cells_put turns the
 * pair into two emoji cells (ST_EMOJI, ST_EMOJI_R); wrap_text and set_preview never split it. */
#define EMOJI_LEAD(b)  ((b) >= 0x90 && (b) <= 0x9F)
#define EMOJI_TRAIL(b) ((b) >= 0x80 && (b) <= 0x8F)
#define EMOJI_IDX(b0, b1) ((((b0) & 0x0F) << 4) | ((b1) & 0x0F))
#define ST_EMOJI    0x40            /* cell style: cell_ch is an emoji index, left half */
#define ST_EMOJI_R  0x80            /* with ST_EMOJI: the right half */

static void (*log_hook)(const char *line);
static ULONG unknown_cps[24]; static int unknown_n;

static void log_unknown_emoji(ULONG cp)
{
    static const char hexd[] = "0123456789ABCDEF";
    char line[40]; int i, k = 0, sh;
    for (i = 0; i < unknown_n; i++) if (unknown_cps[i] == cp) return;
    if (unknown_n < 24) unknown_cps[unknown_n++] = cp;
    if (!log_hook) return;
    { const char *t = "emoji: unknown U+"; while (*t) line[k++] = *t++; }
    for (sh = 20; sh >= 0; sh -= 4) { int d = (int)((cp >> sh) & 15); if (d || k > 17 || sh <= 12) line[k++] = hexd[d]; }
    line[k] = 0;
    log_hook(line);
}

static int emoji_lookup(ULONG cp)                /* glyph index or -1 (binary search in the generated map) */
{
    int lo = 0, hi = EMOJI16_MAP_COUNT - 1;
    while (lo <= hi) {
        int mid = (int)(((ULONG)lo + (ULONG)hi) >> 1);
        if (emoji16_map[mid].cp == cp) return emoji16_map[mid].idx;
        if (emoji16_map[mid].cp < cp) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}

static int is_emoji_range(ULONG cp)
{
    return (cp >= 0x1F000 && cp <= 0x1FAFF) || (cp >= 0x2600 && cp <= 0x27BF) || (cp >= 0x2B00 && cp <= 0x2BFF) || cp == 0x203C || cp == 0x2049;
}

static int emit_emoji(int idx, UBYTE *out, int cap, int n)
{
    if (n + 2 > cap) return n;
    out[n++] = (UBYTE)(0x90 | ((idx >> 4) & 15)); out[n++] = (UBYTE)(0x80 | (idx & 15));
    return n;
}

struct conv_state { int zwj_skip, ri_pending; };   /* ZWJ: drop what follows; regional indicators come in pairs */

static int cp_emit(ULONG cp, UBYTE *out, int cap, int n, struct conv_state *cs)
{
    const char *tag = 0;
    int idx;
    if (cp < 0x80 || (cp >= 0xA0 && cp < 0x100)) { cs->zwj_skip = 0; if (n < cap) out[n++] = (UBYTE)cp; return n; }
    if (cp < 0xA0) { if (n < cap) out[n++] = '?'; return n; }
    switch (cp) {
    case 0x2018: case 0x2019: case 0x201A: case 0x2032: tag = "'"; break;
    case 0x201C: case 0x201D: case 0x201E: case 0x2033: tag = "\""; break;
    case 0x2010: case 0x2011: case 0x2012: case 0x2013: case 0x2014: case 0x2212: tag = "-"; break;
    case 0x2026: tag = "..."; break;
    case 0x20AC: tag = "EUR"; break;
    case 0x2022: tag = "\xB7"; break;
    case 0x2122: tag = "TM"; break;
    case 0x2192: tag = "->"; break;
    case 0x2190: tag = "<-"; break;
    case 0x200D: cs->zwj_skip = 1; return n;                                   /* ZWJ: the sequence shows its first emoji */
    case 0x200B: case 0x200C: case 0x2060: case 0xFE0E: case 0xFE0F: case 0xFEFF: case 0x20E3: return n;   /* selectors, keycap */
    default: break;
    }
    if (tag) { cs->zwj_skip = 0; while (*tag && n < cap) out[n++] = (UBYTE)*tag++; return n; }
    if (cp >= 0x1F3FB && cp <= 0x1F3FF) return n;                                /* skin tones */
    if (cp >= 0x1F1E6 && cp <= 0x1F1FF) {                                        /* flags: one glyph per pair */
        if (cs->ri_pending) { cs->ri_pending = 0; return n; }
        cs->ri_pending = 1; return emit_emoji(1, out, cap, n);
    }
    cs->ri_pending = 0;
    if (cs->zwj_skip) { cs->zwj_skip = 0; return n; }                            /* the emoji after a ZWJ */
    idx = emoji_lookup(cp);
    if (idx >= 0) return emit_emoji(idx, out, cap, n);
    if (is_emoji_range(cp)) { log_unknown_emoji(cp); return emit_emoji(0, out, cap, n); }
    if (n < cap) out[n++] = '?';
    return n;
}

int gui_utf8_to_latin1(const UBYTE *s, int len, UBYTE *out, int cap)
{
    int i = 0, n = 0;
    struct conv_state cs; cs.zwj_skip = 0; cs.ri_pending = 0;
    while (i < len) {
        UBYTE c = s[i];
        ULONG cp; int need;
        if (c < 0x80) {                                  /* ASCII run: the common case, a pointer loop (vbcc keeps indices in memory) */
            const UBYTE *p = s + i, *e = s + len; UBYTE *o = out + n, *oe = out + cap;
            while (p < e && o < oe && *p < 0x80) *o++ = *p++;
            i = (int)(p - s); n = (int)(o - out); cs.zwj_skip = 0; cs.ri_pending = 0;
            if (n >= cap) break;
            continue;
        }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; need = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; need = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; need = 3; }
        else { i++; if (n < cap) out[n++] = '?'; continue; }
        if (need && i + need >= len) { i++; if (n < cap) out[n++] = '?'; continue; }
        i++;
        while (need-- > 0) {
            if ((s[i] & 0xC0) != 0x80) { cp = '?'; break; }
            cp = (cp << 6) | (s[i] & 0x3F); i++;
        }
        n = cp_emit(cp, out, cap, n, &cs);
    }
    return n;
}

int gui_latin1_to_utf8(const UBYTE *s, int n, char *out, int cap)
{
    int i, o = 0;
    for (i = 0; i < n; i++) {
        UBYTE c = s[i];
        if (c < 0x80) { if (o + 1 >= cap) break; out[o++] = (char)c; }
        else { if (o + 2 >= cap) break; out[o++] = (char)(0xC0 | (c >> 6)); out[o++] = (char)(0x80 | (c & 0x3F)); }
    }
    if (cap > 0) out[o < cap ? o : cap - 1] = 0;
    return o;
}

/* ---- drawing primitives: a composed cell row, a shadow of every painted row ---------------------------------- */
/* Every text row of the screen has a slot in the shadow (what was painted last: char, pens, style). flush_cells
 * paints only the cells that differ, as runs; a run of background goes to the blitter (RectFill: ~1.7 ms however
 * wide, the CPU gets a third of the chip bus in 640x256x16 and needs 90 us per cell of fill), text cells go to
 * the CPU renderer (280 us per cell against Text()'s 400 us + 1.5 ms per call). */
#define SLOT_HDR    0
#define SLOT_LIST   1                               /* 14 entries x 2 rows */
#define SLOT_FOOT   (SLOT_LIST + 2 * LIST_VISIBLE)
#define SLOT_CONV   (SLOT_FOOT + 1)                 /* 25 rows */
#define SLOT_INPUT  (SLOT_CONV + CONV_ROWS)         /* 2 rows */
#define SLOT_STATUS (SLOT_INPUT + 2)
#define HELP_SLOTS  (1 + L_HELP_N)                  /* title + the help lines */
#define SLOT_HELP   (SLOT_STATUS + 1)
#define NSLOTS      (SLOT_HELP + HELP_SLOTS)
#define HELP_COLS   55
#define SHADOW_CELLS (80 + 2 * LIST_VISIBLE * LIST_COLS + LIST_COLS + CONV_ROWS * (CONV_COLS + 1) + 2 * CONV_COLS + 80 + HELP_SLOTS * HELP_COLS)
static UBYTE  shadow[SHADOW_CELLS * 3];             /* ch, fg<<4|bg, style (0xFF = unknown) */
static UWORD  slot_off[NSLOTS];
static int    blit_pending;                         /* a blitter call since the last WaitBlit */

static void shadow_init(void)
{
    int i; UWORD o = 0;
    for (i = 0; i < NSLOTS; i++) {
        int w;
        slot_off[i] = o;
        if (i == SLOT_HDR || i == SLOT_STATUS) w = 80;
        else if (i < SLOT_FOOT) w = LIST_COLS;
        else if (i == SLOT_FOOT) w = LIST_COLS;
        else if (i < SLOT_INPUT) w = CONV_COLS + 1;
        else if (i < SLOT_STATUS) w = CONV_COLS;
        else w = HELP_COLS;
        o = (UWORD)(o + w);
    }
    for (i = 0; i < SHADOW_CELLS; i++) shadow[3 * i + 2] = 0xFF;
}
static void shadow_invalidate(int slot) { UBYTE *sh = shadow + 3 * slot_off[slot]; int w = (slot + 1 < NSLOTS ? slot_off[slot + 1] : SHADOW_CELLS) - slot_off[slot], i; for (i = 0; i < w; i++) sh[3 * i + 2] = 0xFF; }
static void shadow_copy(int dst, int src) { UBYTE *d = shadow + 3 * slot_off[dst]; const UBYTE *s_ = shadow + 3 * slot_off[src]; int w = slot_off[src + 1] - slot_off[src]; bcopy_(d, s_, (ULONG)w * 3); }

static UBYTE sym_ascii(UBYTE c)
{
    switch (c) {
    case F8_TICK: return 'v'; case F8_DTICK: return 'V'; case F8_CLOCK: return '~'; case F8_CAP_L: case F8_CAP_R: return ' ';
    case F8_DOT: return '*'; case F8_ARROW_DN: return 'v'; case F8_ARROW_UP: return '^'; case F8_ARROW_RT: return '>';
    case F8_HLINE: return '-'; case F8_BANG: return '!'; case F8_BLOCK: return ' '; case F8_ULINE: return '_';
    case F8_TAIL_L: case F8_TAIL_R: return ' ';
    default: return c < 32 ? ' ' : c;
    }
}

static void cpu_sync(void) { if (blit_pending) { scr_wait_blit(); blit_pending = 0; } }

/* a rectangle of one pen: blitter for anything but a few cells */
static void d_fill(int col, int y, int ncols, int h, int pen)
{
    if (text_mode == GUI_TEXT_FAST && (ncols * h < 24 || h <= 2)) { cpu_sync(); ftext_fill(col, y, ncols, h, pen); return; }   /* thin lines (padding) by CPU: a blit costs 1.5 ms however small */
    scr_fill(col * 8, y, ncols * 8, h, pen); blit_pending = 1;
}

static int aa_in = P_INPUT;         /* antialias pen between the incoming bubble (0x335) and the background: 0x123 */
static int aa_pen(int bp) { return bp == P_OWN ? P_AA_OWN : aa_in; }

/* corner profile: pixels cut off per row from the outside in: [air line] glyph row 0, glyph row 1, glyph row 2 */
static void corner_profile(int *air, int *g0, int *g1, int *g2)
{
    int r = bub_radius;
    if (bub_pad) { *air = r; *g0 = r >> 1; *g1 = r >= 4 ? 1 : 0; *g2 = 0; }
    else { *air = 0; *g0 = r; *g1 = r >> 1; *g2 = 0; }
}
static UBYTE lmask(int off, int n) { return (UBYTE)((0xFF >> off) & ~(0xFF >> (off + n > 8 ? 8 : off + n))); }   /* n pixels from the left after off */
static UBYTE rmask(int off, int n) { return (UBYTE)((0xFF << off) & ~(0xFF << (off + n > 8 ? 8 : off + n))); }

/* the pixels of a corner or tail cell that the 8x8 glyph cannot carry: the air lines (padding) and the antialias
 * pixels; col/y = the cell, y the top of the row (the glyph sits at y + bub_pad) */
static void paint_special(int col, int y, UBYTE ch, int bp)
{
    int air, g0, g1, g2, left = (ch == F8_CNR_TL || ch == F8_CNR_BL || ch == F8_CNR_L2), top, bottom, ap = aa_pen(bp);
    int gy = y + bub_pad, ybot = y + row_h - 1;
    if (text_mode != GUI_TEXT_FAST) return;
    if (ch >= F8_CNR_TL && ch <= F8_CNR_R2) {
        corner_profile(&air, &g0, &g1, &g2);
        top = (ch == F8_CNR_TL || ch == F8_CNR_TR || ch == F8_CNR_L2 || ch == F8_CNR_R2);
        bottom = (ch == F8_CNR_BL || ch == F8_CNR_BR || ch == F8_CNR_L2 || ch == F8_CNR_R2);
        if (bub_pad) {   /* the air lines: rounded on the corner side, solid bubble pen on the side the bubble continues */
            if (top) { ftext_plot(col, y, left ? (UBYTE)(0xFF >> air) : (UBYTE)(0xFF << air), bp); if (bub_aa) ftext_plot(col, y, left ? lmask(air, 2) : rmask(air, 2), ap); }
            else ftext_plot(col, y, 0xFF, bp);
            if (bottom) { ftext_plot(col, ybot, left ? (UBYTE)(0xFF >> air) : (UBYTE)(0xFF << air), bp); if (bub_aa) ftext_plot(col, ybot, left ? lmask(air, 2) : rmask(air, 2), ap); }
            else ftext_plot(col, ybot, 0xFF, bp);
        }
        if (bub_aa) {
            if (top) { ftext_plot(col, gy, left ? lmask(g0, 1) : rmask(g0, 1), ap); ftext_plot(col, gy + 1, left ? lmask(g1, 1) : rmask(g1, 1), ap); if (bub_pad) ftext_plot(col, gy + 2, left ? lmask(g2, 1) : rmask(g2, 1), ap); }
            if (bottom) { ftext_plot(col, gy + 7, left ? lmask(g0, 1) : rmask(g0, 1), ap); ftext_plot(col, gy + 6, left ? lmask(g1, 1) : rmask(g1, 1), ap); if (bub_pad) ftext_plot(col, gy + 5, left ? lmask(g2, 1) : rmask(g2, 1), ap); }
        }
        return;
    }
    if (ch >= F8_LTAIL_L && ch <= F8_LTAIL_RT) {
        int k, at_top = (ch == F8_LTAIL_LT || ch == F8_LTAIL_RT), lt = (ch == F8_LTAIL_L || ch == F8_LTAIL_LT);
        for (k = 0; k < bub_tail_rows; k++) {
            int py, len = (int)(((ULONG)bub_tail_len * (ULONG)(bub_tail_rows - k)) / (ULONG)bub_tail_rows);
            if (bub_pad) py = at_top ? (k == 0 ? y : gy + k - 1) : (k == 0 ? ybot : gy + 7 - (k - 1));
            else py = at_top ? gy + k : gy + 7 - k;
            if (bub_pad && k == 0) ftext_plot(col, py, lt ? tail_masks[0] : (UBYTE)(0xFF << (8 - bub_tail_len)), bp);   /* the tip row lies on the air line */
            if (bub_aa && len < 8) ftext_plot(col, py, lt ? (UBYTE)(0x80 >> (8 - len - 1)) : (UBYTE)(0x80 >> len), ap);
        }
    }
}

/* paints cells[c0..c0+n) of the composed row at pixel row y as runs of equal pens; pad = the bubble padding rows
 * above and below the glyphs (conversation rows only) */
static void paint_run(int c0, int n, int y, int pad)
{
    int i = 0;
    while (i < n) {
        int j = i + 1, fg = cell_fg[c0 + i], bg = cell_bg[c0 + i], st = cell_st[c0 + i], blank;
        while (j < n && cell_fg[c0 + j] == fg && cell_bg[c0 + j] == bg && cell_st[c0 + j] == st) j++;
        blank = fg == bg && !(st & ST_EMOJI);
        if (!blank && !(st & ST_EMOJI)) { int k; blank = 1; for (k = i; k < j; k++) if (cell_ch[c0 + k] != ' ') { blank = 0; break; } }
        if (blank) d_fill(c0 + i, y, j - i, 8 + 2 * pad, bg);
        else {
            if (text_mode == GUI_TEXT_FAST && (st & ST_EMOJI)) { int k; cpu_sync(); for (k = i; k < j; k++) ftext_emoji(c0 + k, y + pad, &emoji16_glyph[cell_ch[c0 + k] < EMOJI16_COUNT ? cell_ch[c0 + k] : 0][0][0], (st & ST_EMOJI_R) != 0, bg); }
            else if (text_mode == GUI_TEXT_FAST) { cpu_sync(); ftext_text(c0 + i, y + pad, fg, bg, cell_ch + c0 + i, j - i, st); }
            else {
                char tmp[COLS + 1]; int k;
                for (k = i; k < j; k++) tmp[k - i] = (st & ST_EMOJI) ? emoji16_ascii[cell_ch[c0 + k] < EMOJI16_COUNT ? cell_ch[c0 + k] : 0][(st & ST_EMOJI_R) ? 1 : 0] : (char)sym_ascii(cell_ch[c0 + k]);
                tmp[j - i] = 0;
                scr_text_bg((c0 + i) * 8, y + pad, fg, bg, tmp); if (st & FTEXT_BOLD) scr_text((c0 + i) * 8 + 1, y + pad, fg, tmp);
                for (k = i; k < j; k++) if (cell_ch[c0 + k] >= F8_CNR_TL && cell_ch[c0 + k] <= F8_CNR_R2)   /* square corners on the OS path */
                    scr_fill((c0 + k) * 8, y, 8, 8 + 2 * pad, fg);
                blit_pending = 1;
            }
            if (pad) {                                   /* the air lines in the cell background, then the corner/tail details */
                int k;
                d_fill(c0 + i, y, j - i, pad, bg); d_fill(c0 + i, y + pad + 8, j - i, pad, bg);
                if (text_mode == GUI_TEXT_FAST && !(st & ST_EMOJI)) { cpu_sync(); for (k = i; k < j; k++) if (cell_ch[c0 + k] >= F8_CNR_TL && cell_ch[c0 + k] <= F8_LTAIL_RT) paint_special(c0 + k, y, cell_ch[c0 + k], fg); }
            } else if (bub_aa && text_mode == GUI_TEXT_FAST && !(st & ST_EMOJI)) {
                int k;
                for (k = i; k < j; k++) if (cell_ch[c0 + k] >= F8_CNR_TL && cell_ch[c0 + k] <= F8_LTAIL_RT) paint_special(c0 + k, y, cell_ch[c0 + k], fg);
            }
        }
        i = j;
    }
}

static void flush_cells(int slot, int c0, int n, int y)
{
    UBYTE *sh = shadow + 3 * slot_off[slot];
    int i = 0, drawn = 0;
    while (i < n) {
        int j;
        UBYTE pens = (UBYTE)((cell_fg[c0 + i] << 4) | cell_bg[c0 + i]);
        if (sh[3 * i] == cell_ch[c0 + i] && sh[3 * i + 1] == pens && sh[3 * i + 2] == cell_st[c0 + i]) { i++; continue; }
        /* a run of changed cells; gaps of up to 2 unchanged cells are taken along (one call instead of two) */
        for (j = i + 1; j < n; j++) {
            int same = 1, k;
            for (k = j; k < n && k < j + 3; k++) {
                UBYTE pk = (UBYTE)((cell_fg[c0 + k] << 4) | cell_bg[c0 + k]);
                if (!(sh[3 * k] == cell_ch[c0 + k] && sh[3 * k + 1] == pk && sh[3 * k + 2] == cell_st[c0 + k])) { same = 0; break; }
            }
            if (same && k == j + 3) break;
            if (same && k >= n) break;
        }
        paint_run(c0 + i, j - i, y, slot >= SLOT_CONV && slot < SLOT_INPUT ? bub_pad : 0);
        drawn = 1;
        i = j;
    }
    if (drawn) rows_drawn++;
    for (i = 0; i < n; i++) { sh[3 * i] = cell_ch[c0 + i]; sh[3 * i + 1] = (UBYTE)((cell_fg[c0 + i] << 4) | cell_bg[c0 + i]); sh[3 * i + 2] = cell_st[c0 + i]; }
}

static void cells_clear(int c0, int n, int bg)
{
    int i;
    for (i = 0; i < n; i++) { cell_ch[c0 + i] = ' '; cell_fg[c0 + i] = (UBYTE)bg; cell_bg[c0 + i] = (UBYTE)bg; cell_st[c0 + i] = 0; }
}
static int cells_put(int c, const UBYTE *s, int n, int fg, int bg, int st, int limit)   /* returns next column */
{
    int i;
    for (i = 0; i < n && c < limit; i++, c++) {
        if (EMOJI_LEAD(s[i]) && i + 1 < n && EMOJI_TRAIL(s[i + 1])) {       /* emoji: two cells or nothing */
            UBYTE idx = (UBYTE)EMOJI_IDX(s[i], s[i + 1]);
            if (c + 1 >= limit) break;
            cell_ch[c] = idx; cell_fg[c] = (UBYTE)fg; cell_bg[c] = (UBYTE)bg; cell_st[c] = (UBYTE)(st | ST_EMOJI);
            c++; i++;
            cell_ch[c] = idx; cell_fg[c] = (UBYTE)fg; cell_bg[c] = (UBYTE)bg; cell_st[c] = (UBYTE)(st | ST_EMOJI | ST_EMOJI_R);
            continue;
        }
        cell_ch[c] = s[i]; cell_fg[c] = (UBYTE)fg; cell_bg[c] = (UBYTE)bg; cell_st[c] = (UBYTE)st;
    }
    return c;
}
static int cells_puts(int c, const char *s, int fg, int bg, int st, int limit) { return cells_put(c, (const UBYTE *)s, slen(s), fg, bg, st, limit); }
static void cells_put1(int c, UBYTE ch, int fg, int bg) { cell_ch[c] = ch; cell_fg[c] = (UBYTE)fg; cell_bg[c] = (UBYTE)bg; cell_st[c] = 0; }

/* ---- message store ---------------------------------------------------------------------------------------- */
static LONG text_fit(ULONG len)                 /* offset for len bytes or -1 */
{
    if (mcount == 0) { thead = ttail = 0; return len <= tcap ? 0 : -1; }
    if (ttail > thead) {
        if (tcap - ttail >= len) return (LONG)ttail;
        if (thead >= len) return 0;
        return -1;
    }
    if (ttail < thead) return thead - ttail >= len ? (LONG)ttail : -1;
    return len == 0 ? (LONG)ttail : -1;         /* ttail == thead with messages: the ring is full */
}

static void drop_oldest(void)
{
    struct gui_msg *m = slot_at(0);
    if (m->chat < GUI_MAX_CHATS && chats[m->chat].count) chats[m->chat].count--;
    if (++mhead >= nslots) mhead = 0;
    mcount--; dropped++;
    if (mcount == 0) thead = ttail = 0; else thead = slot_at(0)->toff;
    conv_dirty = 1; conv_full = 1;
}

static struct gui_msg *find_msg(ULONG id, UWORD *index)
{
    UWORD i = mcount;
    while (i-- > 0) { struct gui_msg *m = slot_at(i); if (m->id == id) { if (index) *index = i; return m; } }
    return 0;
}

/* ---- chats ------------------------------------------------------------------------------------------------- */
static void sort_chats(void)                     /* insertion sort by last_ts descending, stable */
{
    int i, j;
    for (i = 1; i < nchats; i++) {
        UBYTE k = order[i];
        for (j = i; j > 0 && chats[order[j - 1]].last_ts < chats[k].last_ts; j--) order[j] = order[j - 1];
        order[j] = k;
    }
}
static int order_pos(int chat) { int i; for (i = 0; i < nchats; i++) if (order[i] == chat) return i; return -1; }

static void list_follow_selection(void)
{
    int pos = cur_chat >= 0 ? order_pos(cur_chat) : 0, old = list_top;
    if (pos < 0) pos = 0;
    if (pos < list_top) list_top = pos;
    if (pos >= list_top + LIST_VISIBLE) list_top = pos - LIST_VISIBLE + 1;
    if (list_top != old) list_dirty_all = 1;
}

static void set_name(struct gui_chat *c, const char *name)
{
    int n = slen(name), i, ascii_only = 1;
    for (i = 0; i < n; i++) if ((UBYTE)name[i] >= 0x80) ascii_only = 0;
    if (ascii_only) { if (n > GUI_NAME_MAX) n = GUI_NAME_MAX; bcopy_(c->name, name, (ULONG)n); c->name_len = (UBYTE)n; }
    else {
        /* UTF-8 or Latin-1? valid UTF-8 continuation structure decides */
        int utf8 = 1;
        for (i = 0; i < n; i++) {
            UBYTE b = (UBYTE)name[i];
            if (b < 0x80) continue;
            if ((b & 0xE0) == 0xC0 && i + 1 < n && ((UBYTE)name[i + 1] & 0xC0) == 0x80) { i += 1; continue; }
            if ((b & 0xF0) == 0xE0 && i + 2 < n && ((UBYTE)name[i + 1] & 0xC0) == 0x80 && ((UBYTE)name[i + 2] & 0xC0) == 0x80) { i += 2; continue; }
            if ((b & 0xF8) == 0xF0 && i + 3 < n && ((UBYTE)name[i + 1] & 0xC0) == 0x80) { i += 3; continue; }
            utf8 = 0; break;
        }
        if (utf8) c->name_len = (UBYTE)gui_utf8_to_latin1((const UBYTE *)name, n, c->name, GUI_NAME_MAX);
        else { if (n > GUI_NAME_MAX) n = GUI_NAME_MAX; bcopy_(c->name, name, (ULONG)n); c->name_len = (UBYTE)n; }
    }
    c->name[c->name_len] = 0;
}

int gui_add_chat(const char *jid, const char *name)
{
    struct gui_chat *c;
    int i = gui_find_chat(jid), n;
    if (i >= 0) { if (name && *name) gui_set_chat_name(i, name); return i; }
    if (nchats >= GUI_MAX_CHATS) return -1;
    i = nchats++;
    c = &chats[i];
    bzero_(c, sizeof *c);
    n = slen(jid); if (n > GUI_JID_MAX - 1) n = GUI_JID_MAX - 1;
    bcopy_(c->jid, jid, (ULONG)n); c->jid[n] = 0;
    set_name(c, name && *name ? name : jid);
    c->used = 1; c->dirty = 1;
    order[i] = (UBYTE)i;
    sort_chats();
    list_dirty_all = 1;
    if (cur_chat < 0) { cur_chat = i; hdr_dirty = 1; conv_dirty = 1; }
    return i;
}

int gui_find_chat(const char *jid) { int i; for (i = 0; i < nchats; i++) if (streq(chats[i].jid, jid)) return i; return -1; }
int gui_set_chat_name(int chat, const char *name)
{
    if (chat < 0 || chat >= nchats) return -1;
    set_name(&chats[chat], name); chats[chat].dirty = 1;
    if (chat == cur_chat) hdr_dirty = 1;
    return 0;
}
const char *gui_chat_jid(int chat) { return chat >= 0 && chat < nchats ? chats[chat].jid : ""; }
int gui_chat_count(void) { return nchats; }
int gui_current_chat(void) { return cur_chat; }
int gui_chat_unread(int chat) { return chat >= 0 && chat < nchats ? chats[chat].unread : 0; }
int gui_chat_messages(int chat) { return chat >= 0 && chat < nchats ? chats[chat].count : 0; }

int gui_select_chat(int chat)
{
    if (chat < 0 || chat >= nchats) return -1;
    if (cur_chat >= 0) chats[cur_chat].dirty = 1;
    cur_chat = chat;
    chats[chat].unread = 0; chats[chat].dirty = 1;
    conv_scroll = 0; conv_dirty = 1; conv_full = 1; hdr_dirty = 1;
    list_follow_selection();
    return 0;
}

/* ---- messages ------------------------------------------------------------------------------------------------ */
static void set_preview(struct gui_chat *c, struct gui_msg *m, const UBYTE *utf8, int len)
{
    UBYTE tmp[64]; int n, i;
    n = gui_utf8_to_latin1(utf8, len > 48 ? 48 : len, tmp, sizeof tmp);
    for (i = 0; i < n && i < 15; i++) { if (tmp[i] == '\n' || tmp[i] == '\r') break; c->prev[i] = tmp[i] < 32 ? ' ' : tmp[i]; }
    if (i > 0 && EMOJI_LEAD(c->prev[i - 1])) i--;                               /* never end on half an emoji */
    c->prev_len = (UBYTE)i; c->prev_from_me = (UBYTE)(m->flags & MF_FROM_ME); c->prev_status = (UBYTE)MF_STATUS(m->flags);
    c->prev_id = m->id; c->last_hh = m->hh; c->last_mm = m->mm;
}

ULONG gui_add_message(int chat, int from_me, ULONG ts, const char *utf8, int len, int status)
{
    struct gui_msg *m; struct gui_chat *c;
    LONG off;
    if (chat < 0 || chat >= nchats || !slots) return 0;
    if (len < 0) len = slen(utf8);
    if (len > GUI_TEXT_MAX) { len = GUI_TEXT_MAX; while (len > 0 && ((UBYTE)utf8[len] & 0xC0) == 0x80) len--; }
    if ((ULONG)len > tcap) return 0;
    if (status < 0 || status > GUI_ST_FAILED) status = from_me ? GUI_ST_PENDING : GUI_ST_READ;
    while (mcount >= nslots || (off = text_fit((ULONG)len)) < 0) { if (mcount == 0) return 0; drop_oldest(); }
    m = slot_at(mcount); mcount++;
    m->id = next_id++; if (next_id == 0) next_id = 1;
    m->ts = ts; m->toff = (UWORD)off; m->tlen = (UWORD)len; m->chat = (UBYTE)chat; m->flags = MF_MAKE(from_me, status);
    local_hm(ts, &m->hh, &m->mm);
    if (len) bcopy_(tring + off, utf8, (ULONG)len);
    ttail = (ULONG)off + (ULONG)len;
    c = &chats[chat];
    c->count++;
    if (ts > c->last_ts || c->last_ts == 0) { c->last_ts = ts ? ts : 1; sort_chats(); list_dirty_all = 1; }
    set_preview(c, m, (const UBYTE *)utf8, len);
    if (!from_me && chat != cur_chat) c->unread++;
    c->dirty = 1;
    if (chat == cur_chat) { conv_dirty = 1; hdr_dirty = 1; }         /* the header shows the message count */
    list_follow_selection();
    return m->id;
}

int gui_set_status(int chat, ULONG msg_id, int status)
{
    if (chat < -1) return -1;
    struct gui_msg *m = find_msg(msg_id, 0);      /* chat is only a hint: the id is unique */
    if (!m || status < 0 || status > GUI_ST_FAILED) return -1;
    m->flags = MF_MAKE(m->flags & MF_FROM_ME, status);
    if (m->chat == cur_chat) { conv_dirty = 1; conv_full = 1; }
    if (m->chat < nchats && chats[m->chat].prev_id == msg_id) { chats[m->chat].prev_status = (UBYTE)status; chats[m->chat].dirty = 1; }
    return 0;
}

void gui_set_connection(int state, const char *detail)
{
    int n;
    if (state < 0 || state > GUI_CONN_ERROR) state = GUI_CONN_ERROR;
    conn_state = state;
    conn_detail_len = 0;
    if (detail) {
        n = slen(detail);
        conn_detail_len = gui_utf8_to_latin1((const UBYTE *)detail, n, conn_detail, sizeof conn_detail);
    }
    hdr_dirty = 1; status_dirty = 1;
}

void gui_set_clock(int hh, int mm) { if (hh != clk_hh || mm != clk_mm) status_dirty = 1; clk_hh = hh; clk_mm = mm; }
void gui_set_time(ULONG now)
{
    UBYTE hh, mm; ULONG day = local_day(now);
    local_hm(now, &hh, &mm);
    gui_set_clock(hh, mm);
    if (day != today_day) { today_day = day; conv_dirty = 1; conv_full = 1; }
}
void gui_set_tz(LONG east) { tz_east = east; }

void gui_stats(struct gui_stats *s)
{
    s->chats = (UWORD)nchats; s->msgs = mcount; s->slots = nslots;
    s->text_cap = tcap;
    s->text_used = mcount == 0 ? 0 : (ttail >= thead ? ttail - thead : tcap - thead + ttail);
    if (mcount && ttail == thead) s->text_used = tcap;
    s->dropped = dropped; s->rows_drawn = rows_drawn; s->scrolls = scroll_count;
}

/* ---- conversation layout ------------------------------------------------------------------------------------- */
static void convert_msg(struct gui_msg *m)
{
    if (conv_id == m->id) return;
    conv_len = gui_utf8_to_latin1(tring + m->toff, m->tlen, conv_buf, GUI_TEXT_MAX);
    conv_id = m->id;
}

#define MAX_MSG_LINES 40
static int wrap_text(const UBYTE *t, int n, int width, UWORD *start, UWORD *len, int maxl)
{
    int pos = 0, nl = 0;
    if (n == 0) { start[0] = 0; len[0] = 0; return 1; }
    while (pos < n && nl < maxl) {
        int end = pos, last_space = -1, i;
        const UBYTE *p = t + pos, *e = t + (n - pos < width ? n : pos + width);
        while (p < e && *p != '\n') { if (*p == ' ') last_space = (int)(p - t); p++; }
        i = (int)(p - t);
        end = i;
        if (i < n && t[i] == '\n') { start[nl] = (UWORD)pos; len[nl] = (UWORD)(end - pos); nl++; pos = i + 1; if (pos == n) { if (nl < maxl) { start[nl] = (UWORD)pos; len[nl] = 0; nl++; } } continue; }
        if (i >= n) { start[nl] = (UWORD)pos; len[nl] = (UWORD)(end - pos); nl++; break; }
        if (t[i] == ' ') { start[nl] = (UWORD)pos; len[nl] = (UWORD)(i - pos); nl++; pos = i + 1; continue; }
        if (last_space > pos) { start[nl] = (UWORD)pos; len[nl] = (UWORD)(last_space - pos); nl++; pos = last_space + 1; continue; }
        if (end > pos + 1 && EMOJI_LEAD(t[end - 1]) && end < n && EMOJI_TRAIL(t[end])) end--;   /* keep an emoji pair together */
        start[nl] = (UWORD)pos; len[nl] = (UWORD)(end - pos); nl++; pos = end;        /* hard break */
    }
    return nl;
}

static int footer_width(int from_me) { return from_me ? 7 : 5; }   /* "HH:MM" + " " + tick */

/* lines of one message into out[] (top to bottom), returns the count; with_sep adds the date separator on top */
static int msg_lines(struct gui_msg *m, int with_sep, struct row *out, int cap)
{
    UWORD st[MAX_MSG_LINES], ln[MAX_MSG_LINES];
    int nl, i, n = 0, from_me = (m->flags & MF_FROM_ME) != 0, fw = footer_width(from_me), cw = 0, inline_footer;
    convert_msg(m);
    nl = wrap_text(conv_buf, conv_len, WRAP_W, st, ln, MAX_MSG_LINES);
    for (i = 0; i < nl; i++) if (ln[i] > cw) cw = ln[i];
    inline_footer = ln[nl - 1] + 1 + fw <= WRAP_W;
    if (inline_footer) { if (ln[nl - 1] + 1 + fw > cw) cw = ln[nl - 1] + 1 + fw; }
    else if (fw > cw) cw = fw;
    if (with_sep && n < cap) {
        bzero_(&out[n], sizeof out[n]);
        out[n].kind = 2; out[n].day = local_day(m->ts); out[n].id = m->id; n++;
    }
    for (i = 0; i < nl && n < cap; i++) {
        struct row *r = &out[n++];
        r->id = m->id; r->kind = 1; r->ln = (UBYTE)i; r->start = st[i]; r->len = ln[i];
        r->bw = (UBYTE)(cw + 2); r->b0 = (UBYTE)(from_me ? CONV_COLS - 1 - r->bw : 1);
        r->flags = (UBYTE)((from_me ? ROW_FROM_ME : 0) | (i == 0 ? ROW_FIRST : 0) | (i == nl - 1 && inline_footer ? ROW_FOOTER : 0));
        r->st = (UBYTE)MF_STATUS(m->flags); r->day = 0;
    }
    if (!inline_footer && n < cap) {
        struct row *r = &out[n++];
        r->id = m->id; r->kind = 3; r->ln = (UBYTE)nl; r->start = 0; r->len = 0;
        r->bw = (UBYTE)(cw + 2); r->b0 = (UBYTE)(from_me ? CONV_COLS - 1 - r->bw : 1);
        r->flags = (UBYTE)((from_me ? ROW_FROM_ME : 0) | ROW_FOOTER); r->st = (UBYTE)MF_STATUS(m->flags); r->day = 0;
    }
    return n;
}

static int next_older(UWORD i, int chat)        /* index of the next older message of chat below i, or -1 */
{
    while (i-- > 0) if (slot_at(i)->chat == chat) return i;
    return -1;
}

/* fills rows_new; returns the number of lines that could not be skipped (scrolled past the beginning) */
static int layout_conv(void)
{
    struct row tmp[MAX_MSG_LINES + 2];
    int fill = conv_rows - 1, skip = conv_scroll, cur, prev;
    int i;
    for (i = 0; i < conv_rows; i++) { bzero_(&rows_new[i], sizeof rows_new[i]); rows_new[i].kind = 0; }
    if (cur_chat < 0 || mcount == 0) return 0;
    cur = next_older(mcount, cur_chat);
    while (cur >= 0 && fill >= 0) {
        struct gui_msg *m = slot_at((UWORD)cur);
        int n, j, with_sep;
        prev = next_older((UWORD)cur, cur_chat);
        with_sep = prev < 0 || local_day(slot_at((UWORD)prev)->ts) != local_day(m->ts);
        n = msg_lines(m, with_sep, tmp, MAX_MSG_LINES + 2);
        for (j = n - 1; j >= 0 && fill >= 0; j--) {
            if (skip > 0) { skip--; continue; }
            rows_new[fill--] = tmp[j];
        }
        cur = prev;
    }
    if (fill >= 0 && conv_scroll > 0) return fill + 1 + skip;    /* room at the top while scrolled: scroll back */
    return skip;
}

static int rows_equal(const struct row *a, const struct row *b)
{
    return a->id == b->id && a->kind == b->kind && a->ln == b->ln && a->start == b->start && a->len == b->len
        && a->b0 == b->b0 && a->bw == b->bw && a->flags == b->flags && a->st == b->st && a->day == b->day;
}

static int day_label(ULONG day, UBYTE *out)
{
    ULONG y, m, d;
    if (today_day && day == today_day) { int n = slen(T(L_TODAY)); bcopy_(out, (const UBYTE *)T(L_TODAY), n); return n; }
    if (today_day && day + 1 == today_day) { int n = slen(T(L_YESTERDAY)); bcopy_(out, (const UBYTE *)T(L_YESTERDAY), n); return n; }
    civil(day, &y, &m, &d);
    if (lang_cur == LANG_DE) { put_dec(out, d, 2); out[2] = '.'; put_dec(out + 3, m, 2); out[5] = '.'; put_dec(out + 6, y, 4); }   /* 27.11.2026 */
    else { put_dec(out, y, 4); out[4] = '-'; put_dec(out + 5, m, 2); out[7] = '-'; put_dec(out + 8, d, 2); }                     /* 2026-11-27 (ISO, unambiguous) */
    return 10;
}

static void compose_footer(int c, struct row *r, struct gui_msg *m, int bp)
{
    UBYTE t[5];
    put_dec(t, m->hh, 2); t[2] = ':'; put_dec(t + 3, m->mm, 2);
    cells_put(c, t, 5, P_LTGREY, bp, 0, COLS);
    if (r->flags & ROW_FROM_ME) {
        UBYTE g; int pen = P_LTGREY;
        switch (r->st) {
        case GUI_ST_PENDING: g = F8_CLOCK; pen = P_GREY; break;
        case GUI_ST_SENT: g = F8_TICK; break;
        case GUI_ST_DELIVERED: g = F8_DTICK; break;
        case GUI_ST_READ: g = F8_DTICK; pen = P_BLUE; break;
        default: g = F8_BANG; pen = P_RED; break;
        }
        cells_put1(c + 5, ' ', bp, bp); cells_put1(c + 6, g, pen, bp);
    }
}

static void draw_conv_row(int i)
{
    struct row *r = &rows_new[i];
    int y = CONV_Y0 + row_h * i, c, bp, from_me, inner_end;
    struct gui_msg *m;
    cells_clear(CONV_COL, CONV_COLS + 1, P_BG);           /* incl. column 79 */
    if (r->kind == 2) {
        UBYTE lab[12]; int n = day_label(r->day, lab), left = CONV_COL + ((CONV_COLS - n - 2) >> 1);
        cells_put1(left, ' ', P_GREY, P_PANEL); cells_put(left + 1, lab, n, P_GREY, P_PANEL, 0, COLS); cells_put1(left + 1 + n, ' ', P_GREY, P_PANEL);
        flush_cells(SLOT_CONV + i, CONV_COL, CONV_COLS + 1, y);
        return;
    }
    if (r->kind == 0 || r->kind == 0xFF) { flush_cells(SLOT_CONV + i, CONV_COL, CONV_COLS + 1, y); return; }
    m = find_msg(r->id, 0);
    if (!m) { flush_cells(SLOT_CONV + i, CONV_COL, CONV_COLS + 1, y); return; }
    from_me = (r->flags & ROW_FROM_ME) != 0;
    bp = from_me ? P_OWN : P_IN;
    c = CONV_COL + r->b0;
    inner_end = c + r->bw - 1;                               /* the right padding cell */
    { int k; for (k = c; k <= inner_end; k++) cells_put1(k, ' ', P_WHITE, bp); }
    {   /* the padding cells carry the rounded corners (bubble pen on the pane background); the corner the tail
         * grows from stays square; the tail cell sits outside the bubble */
        int first = (r->flags & ROW_FIRST) != 0, last = (r->flags & ROW_FOOTER) != 0;
        int tail_left = !from_me, tail_at_top = bub_tail_len == 0 ? 1 : bub_tail_top;
        int sq_top_l = tail_left && tail_at_top, sq_bot_l = tail_left && !tail_at_top;      /* square corners */
        int sq_top_r = from_me && tail_at_top, sq_bot_r = from_me && !tail_at_top;
        UBYTE lg = ' ', rg = ' ';
        if (bub_radius > 0) {
            int tl = first && !sq_top_l, bl = last && !sq_bot_l, tr = first && !sq_top_r, br = last && !sq_bot_r;
            if (tl && bl) lg = F8_CNR_L2; else if (tl) lg = F8_CNR_TL; else if (bl) lg = F8_CNR_BL;
            if (tr && br) rg = F8_CNR_R2; else if (tr) rg = F8_CNR_TR; else if (br) rg = F8_CNR_BR;
        }
        if (lg != ' ') cells_put1(c, lg, bp, P_BG);
        if (rg != ' ') cells_put1(inner_end, rg, bp, P_BG);
        if (tail_at_top ? first : last) {
            UBYTE g;
            if (bub_tail_len == 0) g = from_me ? F8_TAIL_R : F8_TAIL_L;
            else if (tail_at_top) g = from_me ? F8_LTAIL_RT : F8_LTAIL_LT;
            else g = from_me ? F8_LTAIL_R : F8_LTAIL_L;
            if (from_me) cells_put1(inner_end + 1, g, bp, P_BG); else cells_put1(c - 1, g, bp, P_BG);
        }
    }
    if (r->kind == 1) { convert_msg(m); cells_put(c + 1, conv_buf + r->start, r->len, P_WHITE, bp, 0, inner_end); }
    if (r->flags & ROW_FOOTER) compose_footer(inner_end - footer_width(from_me), r, m, bp);
    flush_cells(SLOT_CONV + i, CONV_COL, CONV_COLS + 1, y);
}

static void conv_invalidate(int from, int to)    /* rows [from, to] must be repainted next time */
{
    int i;
    for (i = from; i <= to && i < conv_rows; i++) if (i >= 0) { rows_old[i].kind = 0xFF; shadow_invalidate(SLOT_CONV + i); }
    conv_dirty = 1; conv_full = 1;
}

/* The common case without a full layout: the view is at the bottom, the old row table is valid and only new
 * messages were appended to the chat. Their lines go under the old rows shifted up; 1 when rows_new is ready. */
static int try_append(void)
{
    struct row tmp[MAX_MSG_LINES + 2], lines[CONV_ROWS];
    UWORD idx; struct gui_msg *last; int i, ln = 0, cur, prev;
    if (conv_full || conv_scroll != 0 || cur_chat < 0) return 0;
    for (i = 0; i < conv_rows; i++) if (rows_old[i].kind == 0xFF) return 0;
    if (rows_old[conv_rows - 1].id == 0) return 0;
    last = find_msg(rows_old[conv_rows - 1].id, &idx);
    if (!last || last->chat != cur_chat) return 0;
    if (rows_old[conv_rows - 1].kind == 1 && !(rows_old[conv_rows - 1].flags & ROW_FOOTER)) return 0;   /* a cut message */
    prev = idx;
    for (cur = idx + 1; cur < mcount; cur++) {
        struct gui_msg *m = slot_at((UWORD)cur);
        int with_sep, k;
        if (m->chat != cur_chat) continue;
        with_sep = local_day(slot_at((UWORD)prev)->ts) != local_day(m->ts);
        k = msg_lines(m, with_sep, tmp, MAX_MSG_LINES + 2);
        if (ln + k > conv_rows) return 0;                /* more than a pane of new lines: full layout */
        for (i = 0; i < k; i++) lines[ln++] = tmp[i];
        prev = cur;
    }
    for (i = 0; i < conv_rows - ln; i++) rows_new[i] = rows_old[i + ln];
    for (i = 0; i < ln; i++) rows_new[conv_rows - ln + i] = lines[i];
    return 1;
}

static void redraw_conv(void)
{
    int i, k, over, pass;
    if (!try_append()) {
        for (pass = 0; pass < 3; pass++) {
            over = layout_conv();
            if (over <= 0 || conv_scroll == 0) break;
            conv_scroll -= over; if (conv_scroll < 0) conv_scroll = 0;
        }
    }
    conv_full = 0;
    last_scrolled = 0;
    /* shifted by k rows? up (new message: the top conv_rows-k new rows equal the old rows k..) or down (history
     * scrolled back: the old rows 0.. reappear k rows lower); the pane is scrolled and only the k rows painted */
    if (scroll_mode != GUI_SCROLL_REDRAW) {
        int dir;
        for (dir = 0; dir < 2; dir++) for (k = 1; k <= (int)((ULONG)conv_rows >> 1); k++) {
            int match = 1;
            for (i = 0; i < conv_rows - k; i++) {
                const struct row *o = dir ? &rows_old[i] : &rows_old[i + k], *n = dir ? &rows_new[i + k] : &rows_new[i];
                if (o->kind == 0xFF || !rows_equal(n, o)) { match = 0; break; }
            }
            if (!match) continue;
            if (scroll_mode == GUI_SCROLL_CPU && text_mode == GUI_TEXT_FAST) { cpu_sync(); ftext_scroll_up(CONV_COL, CONV_Y0, CONV_COLS + 1, CONV_H, dir ? -row_h * k : row_h * k, P_BG); }
            else if (text_mode == GUI_TEXT_FAST) scr_scroll_direct(CONV_COL * 8, CONV_Y0, (CONV_COLS + 1) * 8, CONV_H, dir ? -row_h * k : row_h * k);   /* no clear: the new rows are repainted whole */
            else scr_scroll_up(CONV_COL * 8, CONV_Y0, (CONV_COLS + 1) * 8, CONV_H, dir ? -row_h * k : row_h * k, P_BG);
            scroll_count++; last_scrolled = 1;
            if (dir) { for (i = conv_rows - 1; i >= k; i--) shadow_copy(SLOT_CONV + i, SLOT_CONV + i - k); for (i = 0; i < k; i++) shadow_invalidate(SLOT_CONV + i); }
            else { for (i = 0; i < conv_rows - k; i++) shadow_copy(SLOT_CONV + i, SLOT_CONV + i + k); for (i = conv_rows - k; i < conv_rows; i++) shadow_invalidate(SLOT_CONV + i); }
            blit_pending = 1;
            if (dir) for (i = 0; i < k; i++) draw_conv_row(i);
            else for (i = conv_rows - k; i < conv_rows; i++) draw_conv_row(i);
            for (i = 0; i < conv_rows; i++) rows_old[i] = rows_new[i];
            conv_dirty = 0;
            return;
        }
    }
    for (i = 0; i < conv_rows; i++) {
        if (rows_old[i].kind != 0xFF && rows_equal(&rows_new[i], &rows_old[i])) continue;
        draw_conv_row(i);
        rows_old[i] = rows_new[i];
    }
    conv_dirty = 0;
}

/* ---- header, list, input, status, help ----------------------------------------------------------------------- */
static const char *conn_word(int st, int *pen)
{
    switch (st) {
    case GUI_CONN_ONLINE: *pen = P_GREEN; return T(L_ONLINE);
    case GUI_CONN_CONNECTING: *pen = P_YELLOW; return T(L_CONNECTING);
    case GUI_CONN_HANDSHAKE: *pen = P_YELLOW; return T(L_HANDSHAKE);
    case GUI_CONN_ERROR: *pen = P_RED; return T(L_ERROR);
    default: *pen = P_RED; return T(L_OFFLINE);
    }
}

static void draw_header(void)
{
    int c, pen; const char *w = conn_word(conn_state, &pen); int wl = slen(w);
    cells_clear(0, COLS, P_PANEL);
    {   int li = emoji_lookup(0xE000);                     /* the logo glyph (ui/emoji_map.txt U+E000), one cell gap, then the title */
        if (li >= 0) { UBYTE code[2]; code[0] = (UBYTE)(0x90 | (li >> 4)); code[1] = (UBYTE)(0x80 | (li & 15)); cells_put(1, code, 2, P_GREEN, P_PANEL, 0, COLS); cells_puts(4, "Tachyon", P_GREEN, P_PANEL, FTEXT_BOLD, COLS); }
        else cells_puts(1, "Tachyon", P_GREEN, P_PANEL, FTEXT_BOLD, COLS); }
    if (cur_chat >= 0) {
        struct gui_chat *ch = &chats[cur_chat];
        UBYTE t[16]; int n;
        c = cells_put(CONV_COL, ch->name, ch->name_len, P_WHITE, P_PANEL, FTEXT_BOLD, COLS);
        n = dec_len(ch->count); put_dec(t, ch->count, 0);
        c = cells_put(c + 2, t, n, P_GREY, P_PANEL, 0, COLS);
        cells_puts(c + 1, ch->count == 1 ? T(L_MSG_ONE) : T(L_MSG_MANY), P_GREY, P_PANEL, 0, COLS - 12 - wl);
    }
    c = COLS - 2 - wl;
    cells_put1(c - 2, F8_DOT, pen, P_PANEL);
    cells_puts(c, w, P_LTGREY, P_PANEL, 0, COLS);
    flush_cells(SLOT_HDR, 0, COLS, HDR_TEXT_Y);
    hdr_dirty = 0;
}

static void draw_list_entry(int pos)
{
    int y = LIST_Y0 + pos * LIST_ENTRY_H, idx = list_top + pos, bg, chat;
    struct gui_chat *ch;
    if (idx >= nchats) { cells_clear(0, LIST_COLS, P_LIST); flush_cells(SLOT_LIST + 2 * pos, 0, LIST_COLS, y); flush_cells(SLOT_LIST + 2 * pos + 1, 0, LIST_COLS, y + 8); return; }
    chat = order[idx]; ch = &chats[chat];
    bg = chat == cur_chat ? P_SEL : P_LIST;
    /* row 1: name, time */
    cells_clear(0, LIST_COLS, bg);
    cells_put(1, ch->name, ch->name_len > 12 ? 12 : ch->name_len, P_WHITE, bg, 0, 14);
    if (ch->count || ch->last_ts) {
        UBYTE t[5]; put_dec(t, ch->last_hh, 2); t[2] = ':'; put_dec(t + 3, ch->last_mm, 2);
        cells_put(14, t, 5, ch->unread ? P_GREEN : P_GREY, bg, 0, COLS);
    }
    flush_cells(SLOT_LIST + 2 * pos, 0, LIST_COLS, y);
    /* row 2: preview, badge */
    cells_clear(0, LIST_COLS, bg);
    if (ch->count) {
        int c = 1, limit = 19, maxp;
        if (ch->unread) {
            int n = ch->unread > 99 ? 3 : dec_len(ch->unread); UBYTE t[4];
            if (ch->unread > 99) { t[0] = '9'; t[1] = '9'; t[2] = '+'; } else put_dec(t, ch->unread, 0);
            limit = 19 - (n + 2);
            cells_put1(limit, F8_CAP_L, P_GREEN, bg); cells_put(limit + 1, t, n, P_BLACK, P_GREEN, 0, COLS); cells_put1(limit + 1 + n, F8_CAP_R, P_GREEN, bg);
            limit--;
        }
        if (ch->prev_from_me) {
            UBYTE g = ch->prev_status == GUI_ST_PENDING ? F8_CLOCK : ch->prev_status == GUI_ST_SENT ? F8_TICK : ch->prev_status == GUI_ST_FAILED ? F8_BANG : F8_DTICK;
            cells_put1(c, g, ch->prev_status == GUI_ST_READ ? P_BLUE : ch->prev_status == GUI_ST_FAILED ? P_RED : P_GREY, bg); c += 2;
        }
        maxp = limit - c; if (maxp < 0) maxp = 0;
        cells_put(c, ch->prev, ch->prev_len > maxp ? maxp : ch->prev_len, ch->unread ? P_LTGREY : P_GREY, bg, 0, limit);
    }                                                   /* no message yet: the line stays empty (never the JID, the user's rule of live run 22) */
    flush_cells(SLOT_LIST + 2 * pos + 1, 0, LIST_COLS, y + 8);
    ch->dirty = 0;
}

static void draw_list_footer(void)
{
    int below = nchats - list_top - LIST_VISIBLE, c = 1;
    cells_clear(0, LIST_COLS, P_LIST);
    if (list_top > 0) { UBYTE t[4]; cells_put1(c, F8_ARROW_UP, P_GREY, P_LIST); put_dec(t, (ULONG)list_top, 0); c = cells_put(c + 2, t, dec_len((ULONG)list_top), P_GREY, P_LIST, 0, COLS) + 2; }
    if (below > 0) { UBYTE t[4]; cells_put1(c, F8_ARROW_DN, P_GREY, P_LIST); put_dec(t, (ULONG)below, 0); c = cells_put(c + 2, t, dec_len((ULONG)below), P_GREY, P_LIST, 0, COLS); cells_puts(c + 1, T(L_MORE), P_GREY, P_LIST, 0, LIST_COLS); }
    flush_cells(SLOT_FOOT, 0, LIST_COLS, LIST_FOOT_Y);
}

static void draw_list(void)
{
    int pos;
    for (pos = 0; pos < LIST_VISIBLE; pos++) {
        int idx = list_top + pos;
        if (list_dirty_all || (idx < nchats && chats[order[idx]].dirty)) draw_list_entry(pos);
    }
    if (list_dirty_all) draw_list_footer();
    list_dirty_all = 0;
}

static void input_follow_cursor(void)
{
    if (cursor < input_win) input_win = cursor;
    if (cursor >= input_win + INPUT_WIN) input_win = cursor - INPUT_WIN + 1;
    if (input_win > 0 && input_len - input_win < INPUT_WIN - 1) { input_win = input_len - INPUT_WIN + 1; if (input_win < 0) input_win = 0; }
}

static void draw_input(void)
{
    int row, k;
    input_follow_cursor();
    for (row = 0; row < 2; row++) {
        int y = row ? INPUT_ROW2 : INPUT_ROW1;
        cells_clear(CONV_COL, CONV_COLS, P_INPUT);
        if (input_len == 0 && row == 0 && newchat) cells_puts(INPUT_COL + 1, T(L_NEWCHAT_HINT), P_GREY, P_INPUT, 0, COLS);   /* cell 0 is the cursor */
        else if (input_len == 0 && row == 0 && focus != 1) cells_puts(INPUT_COL, T(L_PLACEHOLDER), P_GREY, P_INPUT, 0, COLS);
        for (k = 0; k < INPUT_COLS; k++) {
            int idx = input_win + row * INPUT_COLS + k, c = INPUT_COL + k;
            if (idx < input_len) cells_put1(c, input[idx], P_WHITE, P_INPUT);
            if (idx == cursor && focus == 1) {
                cell_fg[c] = insert_mode ? P_INPUT : P_BLACK; cell_bg[c] = P_CURSOR;        /* the block fades by palette (gui_fade_tick) */
                if (idx >= input_len) cell_ch[c] = ' ';
            }
        }
        if (row == 0 && input_win > 0) cells_put1(CONV_COL, '<', P_GREY, P_INPUT);
        if (row == 1 && input_win + INPUT_WIN < input_len) cells_put1(CONV_COL + CONV_COLS - 1, '>', P_GREY, P_INPUT);
        if (row == 1 && !insert_mode) cells_put1(CONV_COL + CONV_COLS - 1, 'U', P_YELLOW, P_INPUT);
        if (row == 1 && newchat) cells_put1(CONV_COL + CONV_COLS - 2, 'N', P_YELLOW, P_INPUT);
        flush_cells(SLOT_INPUT + row, CONV_COL, CONV_COLS, y);
    }
    input_dirty = 0;
}

static void draw_status(void)
{
    cells_clear(0, COLS, P_PANEL);
    if (conn_detail_len) cells_put(1, conn_detail, conn_detail_len > 36 ? 36 : conn_detail_len, P_LTGREY, P_PANEL, 0, 38);
    if (esc_armed) cells_puts(40, T(L_ESC_AGAIN), P_YELLOW, P_PANEL, 0, 73);
    else if (newchat) cells_puts(40, T(L_NEWCHAT_STATUS), P_YELLOW, P_PANEL, 0, 73);
    else if (focus == 1) cells_puts(40, T(L_HINT_INPUT), P_GREY, P_PANEL, 0, 73);
    else cells_puts(40, T(L_HINT_LIST), P_GREY, P_PANEL, 0, 73);
    if (clk_hh >= 0) { UBYTE t[5]; put_dec(t, (ULONG)clk_hh, 2); t[2] = ':'; put_dec(t + 3, (ULONG)clk_mm, 2); cells_put(74, t, 5, P_WHITE, P_PANEL, 0, COLS); }
    flush_cells(SLOT_STATUS, 0, COLS, STATUS_TEXT_Y);
    status_dirty = 0;
}

#define HELP_COL 23
#define HELP_Y 32
#define HELP_KEYW 15                /* width of the key column (green) */
/* the help lines come from the language table (ui/lang.h, L_HELP_FIRST .. L_HELP_WIPE); the last line is the button */
#define HELP_LINE_Y(i) (HELP_Y + 2 + 8 * ((i) + 2))
static int help_count(void) { return L_HELP_N; }

static void draw_help(void)
{
    int i, n = L_HELP_N, y;
    for (i = 0; i < HELP_SLOTS; i++) shadow_invalidate(SLOT_HELP + i);
    d_fill(HELP_COL, HELP_Y, HELP_COLS, 8 * (n + 3) + 4, P_GREY);                /* frame */
    d_fill(HELP_COL + 1, HELP_Y + 2, HELP_COLS - 2, 8 * (n + 3), P_SEL);
    cells_clear(HELP_COL + 1, HELP_COLS - 2, P_GREEN);
    cells_puts(HELP_COL + 2, T(L_HELP_TITLE), P_BLACK, P_GREEN, FTEXT_BOLD, COLS);
    flush_cells(SLOT_HELP, HELP_COL + 1, HELP_COLS - 2, HELP_Y + 2);
    for (i = 0; i < n; i++) {
        int button = (i == n - 1), bg = button ? (wipe_ask ? P_RED : P_IN) : P_SEL;
        y = HELP_LINE_Y(i);
        cells_clear(HELP_COL + 1, HELP_COLS - 2, bg);
        if (button && wipe_ask) cells_puts(HELP_COL + 1, T(L_WIPE_ASK), P_WHITE, bg, FTEXT_BOLD, HELP_COL + HELP_COLS - 1);   /* up to 53 cells */
        else {
            cells_puts(HELP_COL + 2, T(L_HELP_FIRST + i), P_WHITE, bg, 0, HELP_COL + HELP_COLS - 1);
            { int k; for (k = HELP_COL + 2; k < HELP_COL + 2 + HELP_KEYW; k++) cell_fg[k] = P_GREEN; }   /* the key column */
        }
        flush_cells(SLOT_HELP + 1 + i, HELP_COL + 1, HELP_COLS - 2, y);
    }
    help_dirty = 0;
}

static void help_close(void)
{
    int n = L_HELP_N, y0, y1;
    help_open = 0; wipe_ask = 0;
    y0 = HELP_Y; y1 = HELP_Y + 8 * (n + 3) + 4;
    conv_invalidate((int)((ULONG)(y0 - CONV_Y0) / (ULONG)row_h), (int)((ULONG)(y1 - CONV_Y0 + row_h - 1) / (ULONG)row_h));   /* the box lies inside the conversation pane (unsigned: no __divs) */
}

/* ---- redraw ---------------------------------------------------------------------------------------------------- */
static void draw_static(void)                       /* backgrounds, blitter; the text rows go over them */
{
    scr_fill(0, 0, SCR_W, HDR_H, P_PANEL);                                             /* header */
    scr_fill(0, HDR_H, LIST_COLS * 8, STATUS_Y - HDR_H, P_LIST);                       /* list pane */
    scr_fill(GAP_COL * 8, HDR_H, 16, STATUS_Y - HDR_H, P_BG);                          /* gap */
    scr_fill(CONV_COL * 8, HDR_H, (CONV_COLS + 1) * 8, STATUS_Y - HDR_H, P_BG);        /* conversation + margin */
    scr_fill(CONV_COL * 8, INPUT_Y0, CONV_COLS * 8, INPUT_H, P_INPUT);                 /* input box */
    scr_fill(0, STATUS_Y, SCR_W, SCR_H - STATUS_Y, P_PANEL);                           /* status line */
    blit_pending = 1;
}

int gui_redraw_dirty(void)
{
    ULONG before = rows_drawn;
    if (hdr_dirty) draw_header();
    if (list_dirty_all) draw_list();
    else { int i; for (i = 0; i < nchats; i++) if (chats[i].dirty) { draw_list(); break; } }
    if (conv_dirty && !help_open) redraw_conv();
    if (help_open && help_dirty) draw_help();
    if (input_dirty) draw_input();
    if (status_dirty) draw_status();
    return (int)(rows_drawn - before);
}

void gui_redraw_all(void)
{
    int i;
    scr_set_palette(gui_palette, 16);
    draw_static();
    for (i = 0; i < SHADOW_CELLS; i++) shadow[3 * i + 2] = 0xFF;
    for (i = 0; i < conv_rows; i++) rows_old[i].kind = 0xFF;
    for (i = 0; i < nchats; i++) chats[i].dirty = 1;
    hdr_dirty = list_dirty_all = conv_dirty = input_dirty = status_dirty = 1; conv_full = 1;
    if (help_open) help_dirty = 1;
    gui_redraw_dirty();
    if (help_open) draw_help();
}

static void build_bubble_glyphs(void)
{
    int r, k, air, g0, g1, g2;
    UBYTE *g;
    corner_profile(&air, &g0, &g1, &g2);
    for (k = 0x10; k <= 0x15; k++) for (r = 0; r < 8; r++) font8_glyphs[k][r] = 0xFF;
    {
        UBYTE l0 = (UBYTE)(0xFF >> g0), l1 = (UBYTE)(0xFF >> g1), l2 = (UBYTE)(0xFF >> g2);
        UBYTE r0 = (UBYTE)(0xFF << g0), r1 = (UBYTE)(0xFF << g1), r2 = (UBYTE)(0xFF << g2);
        g = font8_glyphs[F8_CNR_TL]; g[0] = l0; g[1] = l1; g[2] = l2;
        g = font8_glyphs[F8_CNR_BL]; g[7] = l0; g[6] = l1; g[5] = l2;
        g = font8_glyphs[F8_CNR_L2]; g[0] = l0; g[1] = l1; g[2] = l2; g[7] = l0; g[6] = l1; g[5] = l2;
        g = font8_glyphs[F8_CNR_TR]; g[0] = r0; g[1] = r1; g[2] = r2;
        g = font8_glyphs[F8_CNR_BR]; g[7] = r0; g[6] = r1; g[5] = r2;
        g = font8_glyphs[F8_CNR_R2]; g[0] = r0; g[1] = r1; g[2] = r2; g[7] = r0; g[6] = r1; g[5] = r2;
    }
    /* tails: tail_rows rows, the tip row tail_len pixels long, shrinking towards the bubble; with the padding the
     * tip row lies on the air line (painted by paint_special), the glyph carries the rows above it */
    for (k = 0x16; k <= 0x19; k++) for (r = 0; r < 8; r++) font8_glyphs[k][r] = 0;
    for (k = 0; k < 8; k++) tail_masks[k] = 0;
    for (k = 0; k < bub_tail_rows; k++) {
        int len = (int)(((ULONG)bub_tail_len * (ULONG)(bub_tail_rows - k)) / (ULONG)bub_tail_rows), gr = bub_pad ? k - 1 : k;   /* unsigned: no __divs */
        UBYTE left = (UBYTE)(len ? 0xFF >> (8 - len) : 0), right = (UBYTE)(len ? 0xFF << (8 - len) : 0);
        tail_masks[k] = left;
        if (gr < 0 || gr > 7) continue;
        font8_glyphs[F8_LTAIL_L][7 - gr] = left;  font8_glyphs[F8_LTAIL_R][7 - gr] = right;
        font8_glyphs[F8_LTAIL_LT][gr] = left;     font8_glyphs[F8_LTAIL_RT][gr] = right;
    }
    for (r = 0; r < conv_rows; r++) { rows_old[r].kind = 0xFF; shadow_invalidate(SLOT_CONV + r); }
    conv_dirty = 1; conv_full = 1;
}

void gui_set_bubble_style(int radius, int tail_len, int tail_rows, int tail_top)
{
    if (radius < 0) radius = 0;
    if (radius > 7) radius = 7;
    if (tail_len < 0) tail_len = 0;
    if (tail_len > 8) tail_len = 8;
    if (tail_rows < 1) tail_rows = 1;
    if (tail_rows > 8) tail_rows = 8;
    bub_radius = radius; bub_tail_len = tail_len; bub_tail_rows = tail_rows; bub_tail_top = tail_top ? 1 : 0;
    build_bubble_glyphs();
}

void gui_set_incoming_look(UWORD rgb, int aa)
{
    gui_palette[P_IN] = rgb; aa_in = aa;                                   /* takes effect with the next gui_redraw_all (palette load) */
}

void gui_set_bubble_look(int pad, int aa)
{
    int i;
    bub_pad = pad ? 1 : 0; bub_aa = aa ? 1 : 0;
    row_h = 8 + 2 * bub_pad;
    conv_rows = (int)((ULONG)CONV_H / (ULONG)row_h);
    for (i = 0; i < CONV_ROWS; i++) rows_old[i].kind = 0xFF;
    for (i = 0; i < CONV_ROWS; i++) shadow_invalidate(SLOT_CONV + i);
    build_bubble_glyphs();
    conv_scroll = 0;
}

void gui_set_text_mode(int mode)
{
    int i;
    if (mode == GUI_TEXT_FAST && !ftext_ready()) mode = GUI_TEXT_OS;
    if (mode == text_mode) return;
    text_mode = mode;
    for (i = 0; i < SHADOW_CELLS; i++) shadow[3 * i + 2] = 0xFF;    /* the symbols differ between the paths */
    for (i = 0; i < conv_rows; i++) rows_old[i].kind = 0xFF;
    for (i = 0; i < nchats; i++) chats[i].dirty = 1;
    hdr_dirty = list_dirty_all = conv_dirty = input_dirty = status_dirty = 1; conv_full = 1;
}
int  gui_text_mode(void) { return text_mode; }
void gui_set_scroll_mode(int mode) { scroll_mode = mode; }
int  gui_last_scrolled(void) { return last_scrolled; }

/* ---- keys ---------------------------------------------------------------------------------------------------------- */
static void input_insert(UBYTE ch)
{
    int i;
    if (insert_mode || cursor >= input_len) {
        if (input_len >= GUI_INPUT_MAX) return;
        for (i = input_len; i > cursor; i--) input[i] = input[i - 1];
        input[cursor] = ch; input_len++;
    } else input[cursor] = ch;
    cursor++;
    input_dirty = 1;
}

static void input_delete(int at)
{
    int i;
    if (at < 0 || at >= input_len) return;
    for (i = at; i < input_len - 1; i++) input[i] = input[i + 1];
    input_len--;
    input_dirty = 1;
}

static void select_pos(int pos)
{
    if (pos < 0) pos = 0;
    if (pos >= nchats) pos = nchats - 1;
    if (pos < 0 || order[pos] == cur_chat) return;
    gui_select_chat(order[pos]);
}

/* page the chat list without moving the selection (mouse on the footer arrows); the selection follows later */
static void page_list(int dir)
{
    int top = list_top + dir * LIST_VISIBLE, max = nchats - LIST_VISIBLE;
    if (max < 0) max = 0;
    if (top > max) top = max;
    if (top < 0) top = 0;
    if (top != list_top) { list_top = top; list_dirty_all = 1; }
}

static void scroll_conv(int lines)
{
    int s = conv_scroll + lines;
    if (s < 0) s = 0;
    if (s != conv_scroll) { conv_scroll = s; conv_dirty = 1; conv_full = 1; }
}

int gui_pump(LONG key)
{
    UWORD qual = scr_last_qualifier();
    int shift = (qual & SCR_QUAL_SHIFT) != 0, amiga = (qual & SCR_QUAL_AMIGA) != 0;
    action_chat = -1;
    if (key == SCR_KEY_TIMEOUT) return GUI_ACT_NONE;
    fade_phase = FADE_UP;                                                          /* a key: cursor fully on, then it fades */
    if (help_open) {                                                               /* the help swallows every key; L (or a click on its last line) asks "Alle Chats l\xF6schen?", J wipes */
        if (wipe_ask) { help_close(); return (key == 'j' || key == 'J' || key == 'y' || key == 'Y') ? GUI_ACT_WIPE_HISTORY : GUI_ACT_NONE; }
        if (key == 'l' || key == 'L') { wipe_ask = 1; help_dirty = 1; return GUI_ACT_NONE; }
        if (key == 'e' || key == 'E' || key == 'd' || key == 'D') {                     /* language: the help stays open and shows the change */
            int de = (key == 'd' || key == 'D');
            if (de == lang_cur) return GUI_ACT_NONE;
            gui_set_language(de); return GUI_ACT_LANGUAGE;
        }
        if (key == SCR_KEY_MOUSE) {
            WORD mx, my; int by = HELP_LINE_Y(help_count() - 1);
            scr_last_mouse(&mx, &my);
            if (mx >= HELP_COL * 8 && mx < (HELP_COL + HELP_COLS) * 8 && my >= by && my < by + 8) { wipe_ask = 1; help_dirty = 1; return GUI_ACT_NONE; }
        }
        help_close(); return GUI_ACT_NONE;
    }
    if (key == SCR_KEY_MOUSE) {                                                    /* left click: a list entry picks the chat, the input field takes the focus */
        WORD mx, my; scr_last_mouse(&mx, &my);
        if (mx >= 0 && mx < LIST_COLS * 8 && my >= LIST_Y0 && my < LIST_Y0 + LIST_VISIBLE * LIST_ENTRY_H) {
            int pos = list_top + ((my - LIST_Y0) >> 4), before = cur_chat;     /* LIST_ENTRY_H == 16 */
            if (pos < nchats) {
                select_pos(pos);
                if (focus != 1) { focus = 1; input_dirty = 1; status_dirty = 1; }
                if (cur_chat != before) { action_chat = cur_chat; return GUI_ACT_SWITCH; }
            }
        } else if (mx >= 0 && mx < LIST_COLS * 8 && my >= LIST_FOOT_Y && my < LIST_FOOT_Y + 8) {
            page_list(mx < 10 * 8 ? -1 : 1);                                      /* footer: left half "up N", right half "down N weitere" */
        } else if (mx >= CONV_COL * 8 && my >= INPUT_Y0 && my < INPUT_Y0 + INPUT_H) {
            if (focus != 1) { focus = 1; input_dirty = 1; status_dirty = 1; }
        } else if (mx >= CONV_COL * 8 && my >= CONV_Y0 && my < CONV_Y0 + CONV_H) {
            scroll_conv(my < CONV_Y0 + CONV_H / 2 ? conv_rows - 1 : -(conv_rows - 1));   /* upper half: a page back in time, lower half: forward */
        }
        return GUI_ACT_NONE;
    }
    if (key != 27 && esc_armed) { esc_armed = 0; status_dirty = 1; }
    if (key & SCR_KEY_RAW) {
        int code = key & 0xFF;
        switch (code) {
        case 0x50: case SCR_KEY_HELP: help_open = 1; help_dirty = 1; return GUI_ACT_NONE;          /* F1, Help */
        case 0x51: insert_mode = !insert_mode; input_dirty = 1; return GUI_ACT_NONE;                 /* F2 */
        case 0x52:                                                                                   /* F3: new chat by number */
            newchat = !newchat; input_len = cursor = input_win = 0;
            if (focus != 1) focus = 1;
            input_dirty = 1; status_dirty = 1; return GUI_ACT_NONE;
        case SCR_KEY_UP:
            if (shift) scroll_conv(conv_rows - 1);
            else if (focus == 0) { int p = order_pos(cur_chat), before = cur_chat; select_pos(p - 1); if (cur_chat != before) { action_chat = cur_chat; return GUI_ACT_SWITCH; } }
            else scroll_conv(1);
            return GUI_ACT_NONE;
        case SCR_KEY_DOWN:
            if (shift) scroll_conv(-(conv_rows - 1));
            else if (focus == 0) { int p = order_pos(cur_chat), before = cur_chat; select_pos(p + 1); if (cur_chat != before) { action_chat = cur_chat; return GUI_ACT_SWITCH; } }
            else scroll_conv(-1);
            return GUI_ACT_NONE;
        case SCR_KEY_LEFT:
            if (focus != 1) { focus = 1; input_dirty = 1; status_dirty = 1; }
            if (shift) cursor = 0; else if (cursor > 0) cursor--;
            input_dirty = 1; return GUI_ACT_NONE;
        case SCR_KEY_RIGHT:
            if (focus != 1) { focus = 1; input_dirty = 1; status_dirty = 1; }
            if (shift) cursor = input_len; else if (cursor < input_len) cursor++;
            input_dirty = 1; return GUI_ACT_NONE;
        default: return GUI_ACT_NONE;
        }
    }
    if (amiga && (key == 'q' || key == 'Q')) return GUI_ACT_QUIT;
    switch (key) {
    case 9:                                                                        /* Tab */
        focus = !focus; input_dirty = 1; status_dirty = 1; return GUI_ACT_NONE;
    case 13:                                                                       /* Return */
        if (focus == 0) { focus = 1; input_dirty = 1; status_dirty = 1; return GUI_ACT_NONE; }
        if (newchat) {                                                             /* the digits of the typed number (a leading + or 00 dropped) */
            int i, n = 0;
            for (i = 0; i < input_len; i++) if (input[i] >= '0' && input[i] <= '9') outgoing[n++] = input[i];
            while (n > 1 && outgoing[0] == '0') { bcopy_(outgoing, outgoing + 1, (ULONG)n - 1); n--; }
            if (n < 6) return GUI_ACT_NONE;                                       /* too short for a number: keep editing */
            outgoing_len = n; outgoing[n] = 0;
            newchat = 0; input_len = cursor = input_win = 0; input_dirty = 1; status_dirty = 1;
            return GUI_ACT_NEW_CHAT;
        }
        if (input_len == 0 || cur_chat < 0) return GUI_ACT_NONE;
        bcopy_(outgoing, input, (ULONG)input_len); outgoing_len = input_len; outgoing[outgoing_len] = 0;
        input_len = cursor = input_win = 0; input_dirty = 1;
        action_chat = cur_chat;
        return GUI_ACT_SEND;
    case 27:                                                                       /* Esc */
        if (input_len || newchat) { input_len = cursor = input_win = 0; newchat = 0; input_dirty = 1; status_dirty = 1; esc_armed = 0; return GUI_ACT_NONE; }
        if (esc_armed) { esc_armed = 0; return GUI_ACT_QUIT; }
        esc_armed = 1; status_dirty = 1; return GUI_ACT_NONE;
    case 8:  if (cursor > 0) { cursor--; input_delete(cursor); } return GUI_ACT_NONE;   /* Backspace */
    case 127: input_delete(cursor); return GUI_ACT_NONE;                           /* Del */
    case 1:  cursor = 0; input_dirty = 1; return GUI_ACT_NONE;                     /* Ctrl-A */
    case 5:  cursor = input_len; input_dirty = 1; return GUI_ACT_NONE;             /* Ctrl-E */
    case 11: input_len = cursor; input_dirty = 1; return GUI_ACT_NONE;             /* Ctrl-K: kill to end */
    default: break;
    }
    if (key >= 32 && key < 256 && !(key >= 0x80 && key < 0xA0)) {
        if (focus != 1) { focus = 1; status_dirty = 1; }
        input_insert((UBYTE)key);
    }
    return GUI_ACT_NONE;
}

int gui_action_chat(void) { return action_chat; }
int gui_take_outgoing(char *utf8, int cap)
{
    int n = gui_latin1_to_utf8(outgoing, outgoing_len, utf8, cap);
    outgoing_len = 0;
    return n;
}
int gui_input_length(void) { return input_len; }
int gui_focus(void) { return focus; }
int gui_help_visible(void) { return help_open; }
int gui_newchat_mode(void) { return newchat; }
void gui_set_log(void (*fn)(const char *line)) { log_hook = fn; }

/* language: every text is read from the table when it is drawn, so a switch only marks everything dirty (the
 * conversation fully, for the date separators); the shadow buffer keeps cells that did not change from repainting */
void gui_set_language(int de)
{
    int i;
    lang_set(de);
    for (i = 0; i < conv_rows; i++) rows_old[i].kind = 0xFF;
    for (i = 0; i < nchats; i++) chats[i].dirty = 1;
    hdr_dirty = list_dirty_all = conv_dirty = input_dirty = status_dirty = 1; conv_full = 1;
    if (help_open) help_dirty = 1;
}
int gui_language(void) { return lang_cur; }

/* cursor fade: pen P_CURSOR runs between the input box colour and white (yellow in overwrite mode) on a smoothstep
 * ramp; the cell itself is painted once (bg P_CURSOR), every step is one SetRGB4. No division but the phase clock. */
static const UBYTE fade_ease[FADE_STEPS + 1] = { 0, 3, 11, 24, 40, 59, 81, 104, 128, 151, 174, 196, 215, 231, 244, 252, 255 };
static UWORD fade_mix(UWORD lo, UWORD hi, int e)
{
    UWORD out = 0; int sh;
    for (sh = 0; sh < 12; sh += 4) {
        int a = (lo >> sh) & 15, b = (hi >> sh) & 15, v = b >= a ? a + (((b - a) * e + 128) >> 8) : a - (((a - b) * e + 128) >> 8);
        out |= (UWORD)(v << sh);
    }
    return out;
}
void gui_fade_tick(ULONG ms)
{
    ULONG d = ms - fade_last_ms; int level; UWORD rgb;
    if (d > FADE_PERIOD) d = FADE_PERIOD;
    fade_last_ms = ms;
    if (focus != 1 || help_open) { fade_phase = FADE_PERIOD - FADE_REST; level = 0; }    /* off; the next focus starts dark and rises */
    else {
        fade_phase += d;
        if (fade_phase >= FADE_PERIOD) fade_phase -= FADE_PERIOD;
        if (fade_phase < FADE_UP) level = (int)((fade_phase * FADE_STEPS) / FADE_UP);
        else if (fade_phase < FADE_UP + FADE_HOLD) level = FADE_STEPS;
        else if (fade_phase < FADE_UP + FADE_HOLD + FADE_DOWN) level = FADE_STEPS - (int)(((fade_phase - FADE_UP - FADE_HOLD) * FADE_STEPS) / FADE_DOWN);
        else level = 0;
    }
    fade_level = level;
    rgb = fade_mix(gui_palette[P_INPUT], insert_mode ? gui_palette[P_WHITE] : gui_palette[P_YELLOW], fade_ease[level]);
    if (rgb != fade_rgb) { fade_rgb = rgb; scr_set_pen(P_CURSOR, rgb); }
}
int gui_fade_level(void) { return fade_level; }
int gui_emoji_index(ULONG cp) { return emoji_lookup(cp); }

void gui_clear_all(void)
{
    int i;
    mhead = mcount = 0; thead = ttail = 0; dropped = 0;                 /* the arena: descriptors and text ring (ids stay monotonic) */
    for (i = 0; i < GUI_MAX_CHATS; i++) chats[i].used = 0;
    nchats = 0; cur_chat = -1; list_top = 0; conv_scroll = 0;
    conv_id = 0; conv_len = 0;
    focus = 0; help_open = 0; wipe_ask = 0; esc_armed = 0; newchat = 0;
    input_len = cursor = input_win = 0; outgoing_len = 0; action_chat = -1;
    conv_invalidate(0, conv_rows - 1);                                  /* also under a help box */
    hdr_dirty = list_dirty_all = conv_dirty = input_dirty = status_dirty = 1; conv_full = 1;
}

/* ---- init ------------------------------------------------------------------------------------------------------------ */
int gui_init(void *arena, ULONG size)
{
    UBYTE *planes[8]; UWORD bpr; int depth, i;
    UBYTE lo, hi; const UBYTE *cd; UWORD mod; const ULONG *cl;
    if (!arena || size < GUI_ARENA_MIN) return -1;
    nslots = (UWORD)((size / 4) / sizeof(struct gui_msg));
    slots = (struct gui_msg *)arena;
    tring = (UBYTE *)arena + (ULONG)nslots * sizeof(struct gui_msg);
    tcap = size - (ULONG)nslots * sizeof(struct gui_msg);
    mhead = mcount = 0; thead = ttail = 0; next_id = 1; dropped = 0;
    nchats = 0; cur_chat = -1; list_top = 0; conv_scroll = 0;
    focus = 0; help_open = 0; esc_armed = 0; insert_mode = 1; newchat = 0;   /* the list first: Up/Down picks a chat, typing jumps to the input */
    input_len = cursor = input_win = 0; outgoing_len = 0;
    conv_id = 0; conv_len = 0; rows_drawn = 0; scroll_count = 0;
    conn_state = GUI_CONN_OFFLINE; conn_detail_len = 0; clk_hh = -1; today_day = 0;
    for (i = 0; i < conv_rows; i++) rows_old[i].kind = 0xFF;
    for (i = 0; i < GUI_MAX_CHATS; i++) chats[i].used = 0;
    shadow_init(); blit_pending = 0;
    if (scr_font_glyphs(&lo, &hi, &cd, &mod, &cl)) font8_load(lo, hi, cd, mod, cl); else font8_load_symbols();
    gui_set_bubble_look(bub_pad, bub_aa);              /* also builds the corner and tail glyphs for the current style */
    depth = scr_planes(planes, 8, &bpr);
    if (depth > 0) ftext_init(planes, depth, bpr);
    text_mode = ftext_ready() ? GUI_TEXT_FAST : GUI_TEXT_OS;
    scroll_mode = GUI_SCROLL_BLIT;
    hdr_dirty = list_dirty_all = conv_dirty = input_dirty = status_dirty = 1; conv_full = 1;
    return 0;
}
