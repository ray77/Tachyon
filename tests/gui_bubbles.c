/*
 * Tachyon - renders the bubble-shape variants of the chat interface on the host screen for the user to choose:
 * the same conversation in the variants under discussion (round 2: radius 4, tail 8x4 bottom or top, one pixel row
 * of air above and below the text, with and without antialiased corners). build/gui-bubbles-<n>.ppm; tools/gui_bubbles_compare.py crops and stacks them.
 *   make gui-bubbles
 */
#include <stdio.h>
#include <string.h>
#include "../ui/gui.h"
#include "../ui/screen_host.h"

static unsigned char arena[48 * 1024];

int main(int argc, char **argv)
{
    const char *outdir = argc > 1 ? argv[1] : "build";
    /* the bubble shape is the chosen default (r4, tail 8x4 at the top, air, antialias); compared here: the colour of
     * the incoming bubbles with a matching antialias pen (old 0x223 / pen 8 = 0x112; lighter 0x335 / pen 15 = 0x123;
     * 0x446 / pen 5 = 0x223) */
    static const struct { UWORD rgb; int aa_pen; const char *name; } variants[] = {
        { 0x223, 8, "alt-223" }, { 0x335, 15, "hell1-335" }, { 0x446, 5, "hell2-446" }
    };
    ULONG base = 1795780800UL;
    int v, a;
    char path[256];
    scr_open();
    gui_init(arena, sizeof arena);
    gui_set_tz(3600);
    gui_set_time(base + 7200);
    gui_set_connection(GUI_CONN_ONLINE, "web.whatsapp.com, Noise XX, Herzschlag 1 s");
    a = gui_add_chat("4917612345678@s.whatsapp.net", "Anna M\xC3\xBCller");
    gui_add_chat("4915112345678@s.whatsapp.net", "J\xC3\xB6rg");
    gui_add_message(a, 0, base - 86400 + 3600 * 8, "Hallo Domy! Hast du den Amiga schon ans Netz bekommen? \xF0\x9F\x98\x80", -1, GUI_ST_READ);
    gui_add_message(a, 1, base - 86400 + 3600 * 9, "Fast. TLS 1.3 l\xC3\xA4uft, der Noise-Handshake auch. Heute Abend kommt die Oberfl\xC3\xA4" "che dran.", -1, GUI_ST_READ);
    gui_add_message(a, 0, base + 60, "Sch\xC3\xB6n! Und das hier liest du jetzt echt auf einem 68000 mit 7 MHz?", -1, GUI_ST_READ);
    gui_add_message(a, 1, base + 120, "Ja.", -1, GUI_ST_DELIVERED);
    gui_add_message(a, 0, base + 180, "Kurz.", -1, GUI_ST_READ);
    gui_add_message(a, 1, base + 240, "Und wie sieht es aus? Sprechblasen mit runden Ecken und einer richtigen Spitze - drei Zeilen, damit man die Form sieht.", -1, GUI_ST_READ);
    gui_add_message(a, 0, base + 300, "Zeig mal.", -1, GUI_ST_READ);
    gui_add_message(a, 1, base + 1150, "gr\xC3\xBC\xC3\x9F" "e vom 68000-Amiga", -1, GUI_ST_SENT);
    for (v = 0; v < (int)(sizeof variants / sizeof variants[0]); v++) {
        gui_set_incoming_look(variants[v].rgb, variants[v].aa_pen);
        gui_redraw_all();
        snprintf(path, sizeof path, "%s/gui-bubbles-%s.ppm", outdir, variants[v].name);
        scr_host_write_ppm(path);
        printf("%s\n", path);
    }
    scr_close();
    return 0;
}
