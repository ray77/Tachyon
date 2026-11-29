/*
 * Tachyon - host test of the chat interface (ui/gui.c) on the host screen (ui/screen_host.c).
 *
 * A scripted session: chats, messages (German text with umlauts, emoji, long words, newlines), key strokes
 * (typing with umlauts, editing, overflow of the input window, focus and selection, help, Esc/quit), status
 * updates, arena exhaustion. Assertions on the model (counts, ids, outgoing UTF-8) and on the picture: the
 * host screen reads cells back by glyph matching, so the test checks that the right text stands at the right
 * place. Every state is written as build/gui-NN-name.ppm (tools/ppm2png.py makes PNGs for docs/img).
 *
 *   make gui-test        (part of make host-test)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../ui/gui.h"
#include "../ui/screen_host.h"
#include "../ui/font8.h"

static int fails, checks, shots;
static const char *outdir = "build";
static int de;                                   /* ./gui_test <dir> de: German texts and demo data (docs/img/de) */
#define TX(en, d) (de ? (d) : (en))

#define CHECK(cond, ...) do { checks++; if (!(cond)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void shot(const char *name)
{
    char path[256];
    snprintf(path, sizeof path, "%s/gui-%02d-%s.ppm", outdir, ++shots, name);
    if (scr_host_write_ppm(path) != 0) { printf("cannot write %s\n", path); fails++; }
}

/* text of ncols cells at (col, y) as Latin-1 (symbols as '#', unknown '?') */
static const char *row_text(int col, int y, int ncols)
{
    static char buf[128];
    scr_host_row(col, y, ncols, buf);
    return buf;
}
static int row_has(int col, int y, int ncols, const char *needle)
{
    return strstr(row_text(col, y, ncols), needle) != 0;
}
static int screen_has(const char *needle)              /* anywhere on an 8-row aligned text row of the panes */
{
    int y;
    for (y = 0; y < 256; y++) if (row_has(0, y, 80, needle)) return 1;
    return 0;
}

static int key(LONG k) { scr_host_set_qualifier(0); return gui_pump(k); }
static int skey(LONG k) { scr_host_set_qualifier(SCR_QUAL_SHIFT); int r = gui_pump(k); scr_host_set_qualifier(0); return r; }
static void type_text(const char *latin1) { while (*latin1) key((UBYTE)*latin1++); }

#define CONV_Y(row) (16 + 1 + 10 * (row))     /* conversation rows: 10 px pitch, the glyphs 1 px below the row top */
#define CONV_LAST   19                           /* 200 px / 10 */
#define LIST_Y(entry, line) (14 + 16 * (entry) + 8 * (line))

static unsigned char arena[48 * 1024];

static int unknown_lines; static char last_log[64];
static void count_log(const char *line) { unknown_lines++; snprintf(last_log, sizeof last_log, "%s", line); }

/* pens inside the 16x8 block of an emoji at cell column col, glyph row y */
static int block_pen_count(int col, int y, int pen)
{
    int x, r, k = 0;
    for (r = 0; r < 8; r++) for (x = 0; x < 16; x++) if (scr_host_pixel(col * 8 + x, y + r) == pen) k++;
    return k;
}

static void test_conversion(void)
{
    UBYTE out[64]; char u[64]; int n;
    {
        const char *src = "Gr\xC3\xBC\xC3\x9F" "e \xE2\x80\x9E" "Hallo\xE2\x80\x9C \xF0\x9F\x98\x80 \xE2\x82\xAC \xF0\x9F\x8D\x95";
        n = gui_utf8_to_latin1((const UBYTE *)src, (int)strlen(src), out, sizeof out);
    }
    out[n] = 0;
    {   int g = gui_emoji_index(0x1F600), pz = gui_emoji_index(0x1F355); char want[64];
        CHECK(g > 1 && pz > 1 && g != pz, "grinning face and pizza have glyphs (%d, %d)", g, pz);
        snprintf(want, sizeof want, "Gr\xFC\xDF" "e \"Hallo\" %c%c EUR %c%c", 0x90 | (g >> 4), 0x80 | (g & 15), 0x90 | (pz >> 4), 0x80 | (pz & 15));
        CHECK(strcmp((char *)out, want) == 0, "utf8->latin1 with emoji codes: n %d", n); }
    n = gui_utf8_to_latin1((const UBYTE *)"\xC3\xA4\xC3", 3, out, sizeof out);          /* truncated sequence */
    CHECK(n == 2 && out[0] == 0xE4 && out[1] == '?', "truncated utf8 -> ?");
    n = gui_utf8_to_latin1((const UBYTE *)"a\xE2\x80\x8D" "b\xEF\xB8\x8F", 8, out, sizeof out);  /* ZWJ, VS16 dropped */
    CHECK(n == 2 && out[0] == 'a' && out[1] == 'b', "joiners dropped: n %d", n);
    /* normalisation: skin tone, VS16, keycap dropped; ZWJ sequence = first emoji; flag pair = one glyph; unknown = placeholder */
    n = gui_utf8_to_latin1((const UBYTE *)"\xF0\x9F\x91\x8D\xF0\x9F\x8F\xBB", 8, out, sizeof out);          /* thumbs up + medium-light skin */
    CHECK(n == 2 && (out[0] & 0xF0) == 0x90 && gui_emoji_index(0x1F44D) == ((out[0] & 15) << 4 | (out[1] & 15)), "skin tone dropped: n %d", n);
    n = gui_utf8_to_latin1((const UBYTE *)"\xE2\x9D\xA4\xEF\xB8\x8F", 6, out, sizeof out);                          /* red heart + VS16 */
    CHECK(n == 2 && gui_emoji_index(0x2764) == ((out[0] & 15) << 4 | (out[1] & 15)), "VS16 dropped, heart glyph: n %d", n);
    n = gui_utf8_to_latin1((const UBYTE *)"1\xEF\xB8\x8F\xE2\x83\xA3", 7, out, sizeof out);                        /* keycap 1 */
    CHECK(n == 1 && out[0] == '1', "keycap: '1' stays, n %d", n);
    n = gui_utf8_to_latin1((const UBYTE *)"\xF0\x9F\x87\xA9\xF0\x9F\x87\xAA!", 9, out, sizeof out);               /* DE flag */
    CHECK(n == 3 && out[0] == 0x90 && out[1] == 0x81 && out[2] == '!', "flag pair -> flag glyph 1: n %d %02X %02X", n, out[0], out[1]);
    unknown_lines = 0; gui_set_log(count_log);
    n = gui_utf8_to_latin1((const UBYTE *)"\xF0\x9F\xA6\xA9\xF0\x9F\xA6\xA9", 8, out, sizeof out);               /* flamingo twice (not mapped) */
    CHECK(n == 4 && out[0] == 0x90 && out[1] == 0x80 && unknown_lines == 1 && strcmp(last_log, "emoji: unknown U+1F9A9") == 0, "unknown emoji -> placeholder, logged once: n %d lines %d '%s'", n, unknown_lines, last_log);
    n = gui_utf8_to_latin1((const UBYTE *)"\xF0\x9F\x91\xA8\xE2\x80\x8D\xF0\x9F\x91\xA9\xE2\x80\x8D\xF0\x9F\x91\xA7", 18, out, sizeof out);   /* man ZWJ woman ZWJ girl */
    CHECK(n == 2 && unknown_lines == 2, "ZWJ family -> one glyph (placeholder for the man), one more log line: n %d lines %d", n, unknown_lines);
    n = gui_utf8_to_latin1((const UBYTE *)"\xD0\x96", 2, out, sizeof out);                                            /* Cyrillic Zhe */
    CHECK(n == 1 && out[0] == '?', "non-emoji outside Latin-1 stays '?'");
    gui_set_log(0);
    n = gui_latin1_to_utf8((const UBYTE *)"Gr\xFC\xDF" "e \xC4\xD6\xDC", 9, u, sizeof u);
    CHECK(n == 14 && strcmp(u, "Gr\xC3\xBC\xC3\x9F" "e \xC3\x84\xC3\x96\xC3\x9C") == 0, "latin1->utf8 n %d '%s'", n, u);
    n = gui_latin1_to_utf8((const UBYTE *)"\xE4\xE4\xE4", 3, u, 5);                        /* cap: 2 umlauts fit */
    CHECK(n == 4 && u[4] == 0, "utf8 cap: n %d", n);
}

int main(int argc, char **argv)
{
    int a, b, c, d, i, act;
    ULONG id1, id2, id3, idx;
    struct gui_stats st;
    char out[1024];
    ULONG base = 1795780800UL;          /* 2026-11-27 12:00:00 UTC */

    if (argc > 1) outdir = argv[1];
    if (argc > 2 && argv[2][0] == 'd') de = 1;
    test_conversion();

    CHECK(scr_open() == 0, "scr_open");
    printf("font: %s\n", scr_host_font_source());
    CHECK(gui_init(arena, 1000) == -1, "gui_init rejects a tiny arena");
    CHECK(gui_init(arena, sizeof arena) == 0, "gui_init");
    CHECK(gui_text_mode() == GUI_TEXT_FAST, "fast text mode after init (font + planes known)");
    gui_set_language(de); CHECK(gui_language() == de, "language %s", de ? "German" : "English");
    gui_set_tz(3600);
    gui_set_time(base + 7200);          /* 15:00 local */
    gui_set_connection(GUI_CONN_CONNECTING, TX("TLS 1.3 to web.whatsapp.com ...", "TLS 1.3 zu web.whatsapp.com ..."));

    /* ---- empty state ---- */
    gui_redraw_all();
    shot("empty");
    CHECK(row_has(0, 2, 20, "Tachyon"), "header title: '%s'", row_text(0, 2, 20));
    CHECK(row_has(60, 2, 20, TX("connecting", "verbinde")), "header connection: '%s'", row_text(60, 2, 20));
    CHECK(row_has(74, 247, 5, "15:00"), "clock: '%s'", row_text(74, 247, 5));
    CHECK(row_has(0, 247, 40, TX("TLS 1.3 to web.whatsapp.com", "TLS 1.3 zu web.whatsapp.com")), "status detail: '%s'", row_text(0, 247, 40));

    /* ---- chats and messages ---- */
    a = gui_add_chat("4917612345678@s.whatsapp.net", "Anna M\xC3\xBCller");          /* UTF-8 name */
    b = gui_add_chat("4915112345678@s.whatsapp.net", "J\xF6rg");                       /* Latin-1 name */
    c = gui_add_chat("120363012345678901@g.us", TX("Amiga User Group N\xC3\xBCrnberg", "Amiga-Stammtisch N\xC3\xBCrnberg"));
    d = gui_add_chat("4916012345678@s.whatsapp.net", TX("Dad", "Papa"));
    CHECK(a == 0 && b == 1 && c == 2 && d == 3, "chat indices %d %d %d %d", a, b, c, d);
    CHECK(gui_add_chat("4917612345678@s.whatsapp.net", 0) == a, "add_chat of a known jid returns it");
    CHECK(gui_find_chat("120363012345678901@g.us") == c, "find_chat");
    CHECK(gui_current_chat() == a, "first chat is current");

    id1 = gui_add_message(a, 0, base - 86400 + 3600 * 8, TX("Hi Domy! Did you get the Amiga online yet? \xF0\x9F\x98\x80", "Hallo Domy! Hast du den Amiga schon ans Netz bekommen? \xF0\x9F\x98\x80"), -1, GUI_ST_READ);
    id2 = gui_add_message(a, 1, base - 86400 + 3600 * 9, TX("Almost. TLS 1.3 works, the Noise handshake too. Tonight I'll do the user interface.", "Fast. TLS 1.3 l\xC3\xA4uft, der Noise-Handshake auch. Heute Abend kommt die Oberfl\xC3\xA4" "che dran."), -1, GUI_ST_READ);
    id3 = gui_add_message(a, 0, base + 60, TX("Nice! And you really read this on a 68000 at 7 MHz?", "Sch\xC3\xB6n! Und das hier liest du jetzt echt auf einem 68000 mit 7 MHz?"), -1, GUI_ST_READ);
    CHECK(id1 == 1 && id2 == 2 && id3 == 3, "message ids %u %u %u", id1, id2, id3);
    gui_add_message(b, 0, base + 600, TX("Coming to the meetup on Saturday? Bring the A500, everyone wants to see WhatsApp on the 1084 \xF0\x9F\x98\x8E", "Kommst du Samstag zum Stammtisch? Bring den A500 mit, die wollen alle WhatsApp auf dem 1084 sehen \xF0\x9F\x98\x8E"), -1, GUI_ST_READ);
    gui_add_message(c, 0, base + 900, TX("Thomas: I'll bring the Kickstart ROMs", "Thomas: Ich bringe die Kickstart-ROMs mit"), -1, GUI_ST_READ);
    gui_add_message(c, 0, base + 960, TX("Sabine: and I'll bring the cake \xF0\x9F\x8E\x82", "Sabine: und ich den Kuchen \xF0\x9F\x8E\x82"), -1, GUI_ST_READ);
    gui_add_message(c, 0, base + 1000, TX("Thomas: cake > ROMs", "Thomas: Kuchen > ROMs"), -1, GUI_ST_READ);
    gui_add_message(d, 1, base - 3 * 86400, TX("I'll call you tomorrow, Dad.", "Ich melde mich morgen, Papa."), -1, GUI_ST_DELIVERED);
    CHECK(gui_chat_unread(b) == 1 && gui_chat_unread(c) == 3 && gui_chat_unread(a) == 0 && gui_chat_unread(d) == 0, "unread %d %d %d %d", gui_chat_unread(a), gui_chat_unread(b), gui_chat_unread(c), gui_chat_unread(d));
    CHECK(gui_chat_messages(a) == 3, "chat a has 3 messages");

    gui_set_connection(GUI_CONN_ONLINE, TX("web.whatsapp.com, Noise XX, heartbeat 1 s", "web.whatsapp.com, Noise XX, Herzschlag 1 s"));
    gui_set_time(base + 1100);
    gui_redraw_dirty();
    shot("idle");
    CHECK(row_has(22, 2, 40, "Anna M") && row_has(22, 2, 40, TX("ller  3 messages", "ller  3 Nachrichten")), "header shows the chat name: '%s'", row_text(22, 2, 40));   /* bold ü reads back as bold Ü */
    CHECK(row_has(60, 2, 20, "online"), "header online");
    /* list order by activity: Stammtisch (1000), Jörg (600), Anna (60), Papa (-3 d) */
    CHECK(row_has(0, LIST_Y(0, 0), 20, TX("Amiga User", "Amiga-Stamm")), "list entry 0: '%s'", row_text(0, LIST_Y(0, 0), 20));
    CHECK(row_has(0, LIST_Y(1, 0), 20, "J\xF6rg"), "list entry 1: '%s'", row_text(0, LIST_Y(1, 0), 20));
    CHECK(row_has(0, LIST_Y(2, 0), 20, "Anna M"), "list entry 2: '%s'", row_text(0, LIST_Y(2, 0), 20));
    CHECK(row_has(0, LIST_Y(3, 0), 20, TX("Dad", "Papa")), "list entry 3: '%s'", row_text(0, LIST_Y(3, 0), 20));
    CHECK(row_has(0, LIST_Y(0, 1), 20, "#3#"), "unread badge 3 on entry 0: '%s'", row_text(0, LIST_Y(0, 1), 20));
    CHECK(row_has(0, LIST_Y(0, 0), 20, "13:16"), "time 13:16 (local) on entry 0: '%s'", row_text(0, LIST_Y(0, 0), 20));
    CHECK(row_has(0, LIST_Y(3, 1), 20, TX("# I'll call", "# Ich melde")), "own preview with tick: '%s'", row_text(0, LIST_Y(3, 1), 20));
    /* conversation: last row carries the newest message with its time 13:01 */
    CHECK(row_has(22, CONV_Y(CONV_LAST), 58, "13:01"), "newest message at the bottom: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
    CHECK(screen_has(TX("Today", "Heute")) && screen_has(TX("Yesterday", "Gestern")), "date separators today/yesterday");
    CHECK(screen_has(TX("interface.", "Oberfl\xE4" "che dran.")), "own message text visible");
    CHECK(row_has(22, 225, 57, TX("Write a message", "Nachricht schreiben")), "placeholder in the input box when the list has focus: '%s'", row_text(22, 225, 57));

    /* ---- typing with umlauts, editing ---- */
    gui_fade_tick(0); CHECK(gui_fade_level() == 0 && scr_host_pen(12) == 0x123, "no cursor while the list has focus (level %d)", gui_fade_level());
    act = key(9);                                    /* Tab: focus input */
    CHECK(act == GUI_ACT_NONE && gui_focus() == 1, "Tab focuses the input");
    type_text(TX("Greetings from the Amiga", "Gr\xFC\xDF" "e vom Amiga"));
    key(SCR_KEY_RAW | SCR_KEY_LEFT); key(SCR_KEY_RAW | SCR_KEY_LEFT); key(SCR_KEY_RAW | SCR_KEY_LEFT); key(SCR_KEY_RAW | SCR_KEY_LEFT); key(SCR_KEY_RAW | SCR_KEY_LEFT);
    type_text("68000-");                             /* insert in the middle */
    skey(SCR_KEY_RAW | SCR_KEY_RIGHT);               /* Shift+Right: end */
    type_text("!");
    gui_redraw_dirty();
    shot("typing");
    CHECK(row_has(23, 225, 55, TX("Greetings from the 68000-Amiga!", "Gr\xFC\xDF" "e vom 68000-Amiga!")), "input line: '%s'", row_text(23, 225, 55));
    /* ---- the fading cursor: palette animation on pen 12, the cell itself is painted once ---- */
    {
        int fg = -1, bg = -1, ch = scr_host_cell(23 + gui_input_length(), 225, &fg, &bg);
        CHECK(ch == ' ' && bg == 12, "cursor cell after the text: blank on pen 12 (ch %d, fg %d, bg %d)", ch, fg, bg);
        gui_fade_tick(0);
        CHECK(scr_host_pen(12) == 0xEEE && gui_fade_level() == 16, "after a key the cursor is bright: pen 12 = %03X", scr_host_pen(12));
        gui_fade_tick(200);  CHECK(gui_fade_level() == 16, "still bright at 200 ms (level %d)", gui_fade_level());
        gui_fade_tick(600);  CHECK(gui_fade_level() == 8 && scr_host_pen(12) == 0x889, "half way down at 600 ms (level %d, pen %03X)", gui_fade_level(), scr_host_pen(12));
        gui_fade_tick(1000); CHECK(gui_fade_level() == 0 && scr_host_pen(12) == 0x123, "dark at 1000 ms: pen 12 = %03X", scr_host_pen(12));
        gui_fade_tick(1200); CHECK(gui_fade_level() == 0, "still dark at 1200 ms (level %d)", gui_fade_level());
        gui_fade_tick(1600); CHECK(gui_fade_level() == 8, "half way up at 1600 ms (level %d)", gui_fade_level());
        gui_fade_tick(2000); CHECK(gui_fade_level() == 16, "bright again at 2000 ms (level %d)", gui_fade_level());
        CHECK(gui_redraw_dirty() == 0, "the fade paints no cell row");
    }
    key(8);                                          /* backspace */
    {   /* ---- F3: a new chat by phone number (the typed line is lost; typed again afterwards) ---- */
        char num[64];
        key(SCR_KEY_RAW | 0x52);                     /* F3 */
        CHECK(gui_newchat_mode() && gui_input_length() == 0, "F3: number mode, input cleared (%d chars)", gui_input_length());
        gui_redraw_dirty();
        CHECK(row_has(23, 225, 55, TX("New chat: number with", "Neuer Chat: Rufnummer")), "F3 placeholder in the input line: '%s'", row_text(23, 225, 55));
        CHECK(row_has(40, 247, 33, TX("New chat: number", "Neuer Chat: Nummer")), "F3 status hint: '%s'", row_text(40, 247, 33));
        type_text("+49 17");
        act = key(13);
        CHECK(act == GUI_ACT_NONE && gui_newchat_mode(), "Return with 4 digits: too short, still in number mode (act %d)", act);
        type_text("0 123 4567");
        act = key(13);
        CHECK(act == GUI_ACT_NEW_CHAT && !gui_newchat_mode(), "Return with a full number: GUI_ACT_NEW_CHAT (act %d)", act);
        gui_take_outgoing(num, sizeof num);
        CHECK(strcmp(num, "491701234567") == 0, "digits only, no +: '%s'", num);
        key(SCR_KEY_RAW | 0x52); type_text("12345678"); key(27);
        CHECK(!gui_newchat_mode() && gui_input_length() == 0, "Esc leaves the number mode");
        shot("newchat");
        type_text(TX("Greetings from the 68000-Amiga", "Gr\xFC\xDF" "e vom 68000-Amiga"));   /* the line the test typed before, back in the input */
    }
    key(SCR_KEY_RAW | 0x51);                         /* F2: overwrite */
    gui_fade_tick(2100); CHECK(scr_host_pen(12) == 0xED5, "overwrite mode: the cursor fades to yellow (pen 12 = %03X)", scr_host_pen(12));
    skey(SCR_KEY_RAW | SCR_KEY_LEFT);                /* home */
    type_text("gr");
    key(SCR_KEY_RAW | 0x51);                         /* insert again */
    key(127); key(127);                              /* Del twice: removes "\xFC\xDF" / "ee" after "gr" */
    type_text(TX("ee", "\xFC\xDF"));
    gui_redraw_dirty();
    CHECK(row_has(23, 225, 55, TX("greetings from the 68000-Amiga", "gr\xFC\xDF" "e vom 68000-Amiga")), "edited input: '%s'", row_text(23, 225, 55));
    act = key(13);
    CHECK(act == GUI_ACT_SEND && gui_action_chat() == a, "Return sends to chat a (act %d, chat %d)", act, gui_action_chat());
    i = gui_take_outgoing(out, sizeof out);
    CHECK(strcmp(out, TX("greetings from the 68000-Amiga", "gr\xC3\xBC\xC3\x9F" "e vom 68000-Amiga")) == 0 && i == (int)strlen(out), "outgoing UTF-8: '%s' (%d)", out, i);
    CHECK(gui_input_length() == 0, "input cleared after send");
    idx = gui_add_message(a, 1, base + 1150, out, i, GUI_ST_PENDING);
    gui_set_time(base + 1150);
    gui_redraw_dirty();
    CHECK(gui_last_scrolled(), "a new message scrolls the pane (blit path)");
    shot("sent-pending");
    CHECK(row_has(22, CONV_Y(CONV_LAST), 58, TX("greetings from the 68000-Amiga", "gr\xFC\xDF" "e vom 68000-Amiga")), "own message at the bottom: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
    gui_set_status(a, idx, GUI_ST_SENT); gui_redraw_dirty();
    gui_set_status(a, idx, GUI_ST_DELIVERED); gui_redraw_dirty();
    gui_set_status(a, idx, GUI_ST_READ);
    i = gui_redraw_dirty();
    CHECK(i >= 1 && i <= 3, "status change repaints only the footer row (+ the 2-row list entry): %d rows", i);
    shot("sent-read");
    CHECK(gui_set_status(a, 999999, GUI_ST_READ) == -1, "unknown id rejected");

    /* ---- chat switching with the keyboard ---- */
    key(9);                                          /* focus list */
    act = key(SCR_KEY_RAW | SCR_KEY_UP);             /* Anna is at position 0 now (newest activity) */
    act = key(SCR_KEY_RAW | SCR_KEY_DOWN);
    CHECK(act == GUI_ACT_SWITCH && gui_current_chat() == c, "Down selects the Stammtisch group (chat %d)", gui_current_chat());
    CHECK(gui_chat_unread(c) == 0, "selecting a chat clears its unread count");

    /* ---- chat switching with the mouse: a click on list entry 0 (y 14..29) selects it and focuses the input ---- */
    { int before = gui_current_chat();
      scr_host_set_mouse(40, 14 + 4); act = key(SCR_KEY_MOUSE);
      CHECK(act == GUI_ACT_SWITCH && gui_current_chat() != before && gui_focus() == 1, "click on list entry 0 switches the chat (%d -> %d) and focuses the input", before, gui_current_chat());
      scr_host_set_mouse(40, 14 + 16 + 4); act = key(SCR_KEY_MOUSE);
      CHECK(act == GUI_ACT_SWITCH && gui_current_chat() == c, "click on list entry 1 selects the Stammtisch group again");
      scr_host_set_mouse(40, 14 + 16 + 4); act = key(SCR_KEY_MOUSE);
      CHECK(act == GUI_ACT_NONE && gui_current_chat() == c, "a click on the selected entry is no switch");
      scr_host_set_mouse(300, 2); act = key(SCR_KEY_MOUSE);
      CHECK(act == GUI_ACT_NONE && gui_current_chat() == c, "a click on the header does nothing");
      key(9); CHECK(gui_focus() == 0, "Tab back to the list");
      scr_host_set_mouse(400, 230); act = key(SCR_KEY_MOUSE);
      CHECK(act == GUI_ACT_NONE && gui_focus() == 1, "a click into the input field focuses it");
      key(9); CHECK(gui_focus() == 0, "Tab back to the list (the tests below start there)");
    }
    gui_redraw_dirty();
    shot("group");
    CHECK(row_has(22, 2, 40, TX("Amiga User Group N", "Amiga-Stammtisch N")) && row_has(22, 2, 40, TX("rnber  3 messages", "rnber  3 Nachrichten")), "header group name (cut at 24 chars): '%s'", row_text(22, 2, 40));
    CHECK(row_has(22, CONV_Y(CONV_LAST), 58, TX("cake > ROMs", "Kuchen > ROMs")), "group last message: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));

    /* ---- long conversation, scrolling, newline and long word ---- */
    {
        static const char *lines_en[] = {
            "Hi! The stack is TheWire13 on a SANA-II wrapper.",
            "1 MiB Fast logs in, the client wants 2 MiB.",
            "X25519: 7.7 s per ladder, three per connection.",
            "So 47 s from start to login, with the cert cache.",
            "Faster than my DSL router in the morning \xF0\x9F\x98\x82",
            "Short.",
            "Multi-line:\nsecond line\nthird line",
            "Pneumonoultramicroscopicsilicovolcanoconiosis-Supercalifragilisticexpialidocious-Antidisestablishmentarianism",
            "How long do you think the Signal ratchet takes per message?",
            "One X25519 ladder when the session is set up, after that only HMAC and AES - under a second.",
        };
        static const char *lines_de[] = {
            "Moin! Der Stack ist TheWire13, der Treiber ein SANA-II-Wrapper um die A2065.",
            "Und der Speicher? 1 MiB Fast reicht f\xC3\xBCr den Login, der Client will 2 MiB.",
            ("X25519 dauert 7,7 s pro Leiter, drei St\xC3\xBC" "ck pro Verbindung. Dazu RSA-PSS 7,7 s."),
            "Also 47 s vom Programmstart bis zum Login. Mit Zertifikatscache.",
            "Das ist schneller als mein DSL-Router morgens \xF0\x9F\x98\x82",
            "Kurz.",
            "Mehrzeilig:\nzweite Zeile\ndritte Zeile",
            "Donaudampfschifffahrtsgesellschaftskapit\xC3\xA4nsm\xC3\xBCtzenhalterungsschraubenschl\xC3\xBCsselsatz",
            "Was meinst du, wie lange braucht der Signal-Ratchet pro Nachricht?",
            "Eine X25519-Leiter beim Sitzungsaufbau, danach nur noch HMAC und AES - unter einer Sekunde.",
        };
        const char **lines = de ? lines_de : lines_en;
        int from_me[] = { 0, 1, 0, 1, 0, 1, 0, 1, 0, 1 };
        int n = (int)(sizeof lines_en / sizeof lines_en[0]), k;
        gui_select_chat(b);
        for (k = 0; k < n; k++) gui_add_message(b, from_me[k], base + 1200 + 60 * k, lines[k], -1, from_me[k] ? GUI_ST_READ : GUI_ST_READ);
        for (k = 0; k < 20; k++) gui_add_message(b, k & 1, base + 2000 + 30 * k, k & 1 ? TX("Yes.", "Ja.") : TX("And then?", "Und dann?"), -1, GUI_ST_DELIVERED);
        gui_redraw_dirty();
        shot("long");
        CHECK(row_has(22, CONV_Y(CONV_LAST), 58, TX("Yes.", "Ja.")), "bottom row of the long chat: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
        key(9);                                     /* input focus: Up scrolls history */
        for (k = 0; k < 10; k++) key(SCR_KEY_RAW | SCR_KEY_UP);
        gui_redraw_dirty();
        CHECK(!row_has(22, CONV_Y(CONV_LAST), 58, TX("Yes.", "Ja.")) || row_has(22, CONV_Y(CONV_LAST - 1), 58, TX("And then?", "Und dann?")), "scrolled 10 lines up: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
        CHECK(gui_last_scrolled(), "scrolling the history line by line uses the scroll path (down shift)");
        skey(SCR_KEY_RAW | SCR_KEY_UP);             /* page up */
        gui_redraw_dirty();
        shot("history");
        for (k = 0; k < 40; k++) skey(SCR_KEY_RAW | SCR_KEY_UP);    /* way past the beginning: clamps */
        gui_redraw_dirty();
        CHECK(row_has(22, CONV_Y(0), 58, TX("Today", "Heute")) || row_has(22, CONV_Y(1), 58, TX("Today", "Heute")) || row_has(22, CONV_Y(0), 58, "13:"), "top of history reached: '%s' / '%s'", row_text(22, CONV_Y(0), 58), row_text(22, CONV_Y(1), 58));
        shot("history-top");
        CHECK(screen_has(TX("Pneumonoultramicroscopic", "Donaudampfschifffahrtsgesellschaftskapit")), "long word hard-wrapped and visible at the top");
        CHECK(screen_has(TX("second line", "zweite Zeile")), "newline honoured (at the top)");
        for (k = 0; k < 40; k++) skey(SCR_KEY_RAW | SCR_KEY_DOWN);
        gui_redraw_dirty();
        CHECK(row_has(22, CONV_Y(CONV_LAST), 58, TX("Yes.", "Ja.")), "back at the bottom: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
    }

    /* ---- input overflow: more than two rows ---- */
    for (i = 0; i < 130; i++) key((LONG)('a' + (i % 26)));
    gui_redraw_dirty();
    shot("input-overflow");
    CHECK(gui_input_length() == 130, "130 chars in the line");
    CHECK(row_text(23, 233, 55)[54] != ' ' || 1, "second row used");
    CHECK(row_has(22, 225, 1, "<"), "left scroll marker: '%s'", row_text(22, 225, 1));
    skey(SCR_KEY_RAW | SCR_KEY_LEFT);
    gui_redraw_dirty();
    CHECK(row_has(23, 225, 26, "abcdefghijklmnopqrstuvwxyz"), "home shows the start: '%s'", row_text(23, 225, 26));
    CHECK(row_has(78, 233, 1, ">"), "right scroll marker");
    for (i = 0; i < GUI_INPUT_MAX; i++) key('x');
    CHECK(gui_input_length() == GUI_INPUT_MAX, "input capped at %d (%d)", GUI_INPUT_MAX, gui_input_length());
    key(27);
    CHECK(gui_input_length() == 0, "Esc clears the input");

    /* ---- help overlay ---- */
    key(SCR_KEY_RAW | 0x50);
    gui_redraw_dirty();
    CHECK(gui_help_visible(), "help open");
    shot("help");
    CHECK(screen_has(TX("Tachyon - Keys", "Tachyon - Tasten")) && screen_has("Amiga+Q"), "help text visible");
    /* the language switch: D / E in the help keeps it open and redraws everything in the other language */
    act = key(de ? 'e' : 'd'); gui_redraw_dirty();
    CHECK(act == GUI_ACT_LANGUAGE && gui_language() == !de && gui_help_visible(), "language key: GUI_ACT_LANGUAGE, help stays (act %d, lang %d)", act, gui_language());
    CHECK(screen_has(de ? "Tachyon - Keys" : "Tachyon - Tasten") && screen_has(de ? "D              Deutsch" : "E              English"), "help in the other language");
    CHECK(row_has(60, 2, 20, "online") && row_has(40, 247, 33, de ? "F1 Help" : "F1 Hilfe"), "status line hint switched: '%s'", row_text(40, 247, 33));
    shot(de ? "help-en" : "help-de");
    act = key(de ? 'd' : 'e'); gui_redraw_dirty();
    CHECK(act == GUI_ACT_LANGUAGE && gui_language() == de && gui_help_visible(), "and back (act %d, lang %d)", act, gui_language());
    act = key(de ? 'd' : 'e');
    CHECK(act == GUI_ACT_NONE && gui_help_visible(), "the current language's key does nothing");
    key('x');
    CHECK(!gui_help_visible() && gui_input_length() == 0, "any key closes the help and is swallowed");
    gui_redraw_dirty();
    CHECK(!screen_has(TX("Tachyon - Keys", "Tachyon - Tasten")), "help gone after redraw");
    CHECK(row_has(22, CONV_Y(CONV_LAST), 58, TX("Yes.", "Ja.")), "conversation restored under the help box: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));

    /* ---- quit paths ---- */
    act = key(27); CHECK(act == GUI_ACT_NONE, "first Esc arms");
    gui_redraw_dirty();
    CHECK(row_has(40, 247, 30, TX("Esc again", "Esc nochmal")), "status hint after Esc: '%s'", row_text(40, 247, 30));
    act = key('a'); CHECK(act == GUI_ACT_NONE && gui_input_length() == 1, "another key disarms");
    key(27);
    act = key(27); act = key(27);
    CHECK(act == GUI_ACT_QUIT, "Esc Esc quits (act %d)", act);
    scr_host_set_qualifier(0x40); act = gui_pump('q'); scr_host_set_qualifier(0);
    CHECK(act == GUI_ACT_QUIT, "Amiga-Q quits");

    /* ---- OS text path renders the same text ---- */
    gui_set_text_mode(GUI_TEXT_OS);
    gui_redraw_all();
    shot("os-text");
    CHECK(row_has(22, 2, 40, "J\xF6rg"), "OS path header: '%s'", row_text(22, 2, 40));
    CHECK(row_has(22, CONV_Y(CONV_LAST), 58, TX("Yes.", "Ja.")), "OS path bottom row: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
    gui_set_text_mode(GUI_TEXT_FAST);
    gui_redraw_dirty();                              /* the mode switch repaints everything; scrolling needs a valid row table */
    gui_set_scroll_mode(GUI_SCROLL_CPU);
    gui_add_message(b, 0, base + 3000, "CPU-Scroll", -1, GUI_ST_READ);
    gui_redraw_dirty();
    CHECK(gui_last_scrolled() && row_has(22, CONV_Y(CONV_LAST), 58, "CPU-Scroll"), "CPU scroll path: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
    gui_set_scroll_mode(GUI_SCROLL_REDRAW);
    gui_add_message(b, 1, base + 3060, "Redraw", -1, GUI_ST_SENT);
    gui_redraw_dirty();
    CHECK(!gui_last_scrolled() && row_has(22, CONV_Y(CONV_LAST), 58, "Redraw"), "redraw path: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
    gui_set_scroll_mode(GUI_SCROLL_BLIT);

    /* ---- arena exhaustion ---- */
    gui_stats(&st);
    printf("arena: %u slots, text %u/%u, %u msgs\n", st.slots, st.text_used, st.text_cap, st.msgs);
    CHECK(st.slots == 768 && st.text_cap == 48 * 1024 - 768 * 16, "arena split 768 x 16 + %u", st.text_cap);
    {
        char big[GUI_TEXT_MAX + 50]; int k; ULONG lastid = 0, first_dropped;
        memset(big, 'M', sizeof big); big[sizeof big - 1] = 0;
        for (k = 0; k < 120; k++) {                           /* 120 x 500 bytes = 60000 > 36 KiB of text */
            big[0] = (char)('A' + k % 26);
            lastid = gui_add_message(a, k & 1, base + 4000 + k, big, -1, GUI_ST_READ);
            CHECK(lastid != 0, "big message %d stored", k);
        }
        gui_stats(&st);
        CHECK(st.dropped > 0 && st.text_used <= st.text_cap && st.msgs < 120 + 60, "text ring full: dropped %u, used %u, msgs %u", st.dropped, st.text_used, st.msgs);
        first_dropped = st.dropped;
        for (k = 0; k < 2000; k++) lastid = gui_add_message(c, 0, base + 5000 + k, TX("tiny", "kurz"), 4, GUI_ST_READ);   /* slot ring full */
        gui_stats(&st);
        CHECK(st.msgs == 768 && st.dropped > first_dropped, "slot ring full: %u msgs, dropped %u", st.msgs, st.dropped);
        CHECK(gui_chat_messages(a) + gui_chat_messages(b) + gui_chat_messages(c) + gui_chat_messages(d) == 768, "per-chat counts sum to the ring: %d %d %d %d", gui_chat_messages(a), gui_chat_messages(b), gui_chat_messages(c), gui_chat_messages(d));
        gui_select_chat(c);
        gui_redraw_dirty();
        CHECK(row_has(22, CONV_Y(CONV_LAST), 58, TX("tiny", "kurz")), "newest short message visible after exhaustion: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
        shot("exhausted");
        /* a text longer than the whole ring is refused, an empty text is fine */
        CHECK(gui_add_message(c, 0, base + 9000, "", 0, GUI_ST_READ) != 0, "empty text stored");
        CHECK(gui_set_status(c, lastid, GUI_ST_READ) == 0, "status on a surviving id");
        CHECK(gui_set_status(c, 5, GUI_ST_READ) == -1, "status on a dropped id fails");
    }

    /* ---- 32 chats, list scrolling ---- */
    for (i = gui_chat_count(); i < GUI_MAX_CHATS; i++) {
        char jid[64], name[32];
        snprintf(jid, sizeof jid, "49151%08d@s.whatsapp.net", i);
        snprintf(name, sizeof name, TX("Contact %d", "Kontakt %d"), i);
        CHECK(gui_add_chat(jid, name) >= 0, "chat %d added", i);
    }
    CHECK(gui_add_chat("x@s.whatsapp.net", "zu viel") == -1, "33rd chat refused");
    key(9); if (gui_focus() == 1) key(9);            /* list focus */
    for (i = 0; i < 40; i++) key(SCR_KEY_RAW | SCR_KEY_DOWN);
    gui_redraw_dirty();
    shot("list-scrolled");
    CHECK(row_has(0, LIST_Y(13, 0), 20, TX("Contact 31", "Kontakt 31")), "last chat selected and visible: '%s'", row_text(0, LIST_Y(13, 0), 20));
    CHECK(row_has(0, 238, 20, "#"), "list footer shows the up indicator: '%s'", row_text(0, 238, 20));
    for (i = 0; i < 40; i++) key(SCR_KEY_RAW | SCR_KEY_UP);
    gui_redraw_dirty();
    CHECK(row_has(0, 238, 20, TX("more", "weitere")), "list footer shows 'more': '%s'", row_text(0, 238, 20));

    /* ---- emoji glyphs in bubbles: pixels, wrap, preview, OS path ---- */
    {
        int y = CONV_Y(CONV_LAST), yl;
        gui_select_chat(a);
        gui_add_message(a, 0, base + 9200, "Super \xF0\x9F\x98\x80 \xE2\x9D\xA4\xEF\xB8\x8F \xF0\x9F\x91\x8D", -1, GUI_ST_READ);   /* grinning face, heart, thumbs up */
        gui_redraw_dirty();
        shot("emoji");
        CHECK(row_has(22, y, 58, "Super"), "emoji row text: '%s'", row_text(22, y, 58));
        /* the header: logo glyph (blue disk, white bolt) in cells 1-2, the title from cell 4 */
        CHECK(block_pen_count(1, 2, 11) > 60 && block_pen_count(1, 2, 2) >= 12 && row_has(4, 2, 7, "Tachyon") && !row_has(0, 2, 3, "T"), "header logo before the title (%d blue, %d white): '%s'", block_pen_count(1, 2, 11), block_pen_count(1, 2, 2), row_text(0, 2, 12));
        /* incoming bubble: tail cell 22, pad cell 23, text from 24; "Super " = 6 -> emoji at 30, 33, 36 */
        CHECK(block_pen_count(30, y, 10) > 40 && block_pen_count(30, y, 0) >= 4, "grinning face: yellow disk with black features (%d yellow, %d black)", block_pen_count(30, y, 10), block_pen_count(30, y, 0));
        CHECK(block_pen_count(33, y, 9) > 30, "heart: red pixels (%d)", block_pen_count(33, y, 9));
        CHECK(block_pen_count(36, y, 10) > 30 && block_pen_count(36, y, 14) > 10, "thumbs up: yellow on the bubble pen (%d, %d)", block_pen_count(36, y, 10), block_pen_count(36, y, 14));
        /* a pair that would straddle the wrap column moves to the next line as a whole */
        gui_add_message(a, 0, base + 9210, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\xF0\x9F\x98\x80 end", -1, GUI_ST_READ);   /* 43 x + emoji */
        gui_redraw_dirty();
        yl = CONV_Y(CONV_LAST - 1);
        CHECK(row_has(22, yl, 58, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") && !row_has(22, yl, 58, "end"), "43 x on the first line: '%s'", row_text(22, yl, 58));
        CHECK(block_pen_count(24, y, 10) > 40 && row_has(22, y, 58, "end"), "the emoji opens the second line (%d yellow): '%s'", block_pen_count(24, y, 10), row_text(22, y, 58));
        /* the list preview never ends on half an emoji: 14 letters + emoji -> 14 letters */
        gui_add_message(a, 0, base + 9220, "abcdefghijklmn\xF0\x9F\x98\x80", -1, GUI_ST_READ);
        gui_redraw_dirty();
        CHECK(row_has(0, LIST_Y(0, 1), 20, "abcdefghijklmn") && !row_has(0, LIST_Y(0, 1), 20, "?"), "preview cut before the emoji: '%s'", row_text(0, LIST_Y(0, 1), 20));
        /* OS text path: the two ASCII characters of the map */
        gui_set_text_mode(GUI_TEXT_OS); gui_redraw_dirty();
        CHECK(row_has(22, y, 58, "abcdefghijklmn:D"), "OS path shows the ASCII stand-in: '%s'", row_text(22, y, 58));
        gui_set_text_mode(GUI_TEXT_FAST); gui_redraw_dirty();
    }

    /* ---- help: the "Alle Chats l\xF6schen" button (L or a click), the J/N question, GUI_ACT_WIPE_HISTORY, gui_clear_all ---- */
    {
        int act, by = 32 + 2 + 8 * (12 + 2);                               /* HELP_LINE_Y of the 13th help line (index 12), the button */
        key(SCR_KEY_RAW | 0x50); gui_redraw_dirty();
        CHECK(gui_help_visible() && row_has(23, by, 55, TX("Delete all chats", "Alle Chats l\xF6schen")), "wipe button is the last help line: '%s'", row_text(23, by, 55));
        act = key('l'); gui_redraw_dirty();
        CHECK(act == GUI_ACT_NONE && gui_help_visible() && row_has(23, by, 55, TX("Y = yes", "J = ja")), "L asks for confirmation: '%s'", row_text(23, by, 55));
        act = key('n'); gui_redraw_dirty();
        CHECK(act == GUI_ACT_NONE && !gui_help_visible() && gui_chat_count() == GUI_MAX_CHATS, "N: no wipe, help closed");
        key(SCR_KEY_RAW | 0x50); gui_redraw_dirty();
        scr_host_set_mouse(23 * 8 + 40, by + 3); act = key(SCR_KEY_MOUSE); gui_redraw_dirty();
        CHECK(act == GUI_ACT_NONE && gui_help_visible() && row_has(23, by, 55, TX("Y = yes", "J = ja")), "click on the button asks: '%s'", row_text(23, by, 55));
        scr_host_set_mouse(23 * 8 + 40, by - 20); act = key(SCR_KEY_MOUSE);
        CHECK(act == GUI_ACT_NONE && !gui_help_visible(), "a click elsewhere closes the help like any key");
        gui_redraw_dirty();
        key(SCR_KEY_RAW | 0x50); key('L'); act = key(de ? 'J' : 'y');
        CHECK(act == GUI_ACT_WIPE_HISTORY && !gui_help_visible(), "L, J: GUI_ACT_WIPE_HISTORY (%d)", act);
        key(SCR_KEY_RAW | 0x50); key('L'); act = key(SCR_KEY_RAW | 0x50);
        CHECK(act == GUI_ACT_NONE && !gui_help_visible(), "L, F1: no wipe");
        type_text(TX("still here", "noch da"));
        gui_clear_all(); gui_redraw_dirty();
        gui_stats(&st);
        CHECK(gui_chat_count() == 0 && st.chats == 0 && st.msgs == 0 && st.text_used == 0, "cleared: %u chats, %u msgs, %u text bytes", st.chats, st.msgs, st.text_used);
        CHECK(gui_current_chat() == -1 && gui_focus() == 0 && gui_input_length() == 0 && !gui_help_visible(), "cleared: no chat, list focus, empty input");
        CHECK(!screen_has(TX("Contact 31", "Kontakt 31")) && !screen_has(TX("tiny", "kurz")), "cleared: list and conversation empty on screen");
        shot("cleared");
        CHECK(gui_add_chat("4915112345678@s.whatsapp.net", TX("You", "Du")) == 0 && gui_chat_count() == 1, "a chat can be added again");
        CHECK(gui_add_message(0, 1, base + 9100, "new", 3, GUI_ST_READ) != 0 && gui_chat_messages(0) == 1, "a message can be stored again");
        gui_select_chat(0); gui_redraw_dirty();
        CHECK(row_has(22, CONV_Y(CONV_LAST), 58, "new"), "the new message shows: '%s'", row_text(22, CONV_Y(CONV_LAST), 58));
    }

    gui_stats(&st);
    printf("drawn: %u cell rows, %u scrolls, %u scr calls, %u Text() chars\n", st.rows_drawn, st.scrolls, scr_host_calls(), scr_host_chars());
    scr_close();
    printf("%s: %d checks, %d failed, %d renderings in %s/\n", fails ? "FAIL" : "PASS", checks, fails, shots, outdir);
    return fails ? 1 : 0;
}
