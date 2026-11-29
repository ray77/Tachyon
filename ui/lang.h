/*
 * Tachyon - the client's visible texts in English (the default) and German (docs/UI.md "Sprache").
 *
 * One id per text, two const tables; vbcc places them in the code segment next to the strings they replace, so the
 * second language costs only its own bytes. lang_set() switches the table pointer, T(id) reads a text when something is
 * drawn - no lookup by string at run time. Who includes this: ui/gui.c (its own texts, Latin-1 because they go into
 * the cells directly), bench/wa_probe_amiga.c (status-line texts, UTF-8: gui_set_connection converts them) and
 * tests/wa_probe_core.c (the media placeholders, ASCII). In the unity builds all three share one table pointer; on the
 * host every program has its own copy and starts in English.
 *
 * Adding a text: a new id before L_COUNT and one line in each table (the compiler rejects a table with too few
 * initialisers only through the test, so keep the two tables in the order of the enum).
 */
#ifndef TACHYON_LANG_H
#define TACHYON_LANG_H

enum lang_id {
    /* ---- ui/gui.c (Latin-1) ---- */
    L_TODAY, L_YESTERDAY,
    L_ONLINE, L_CONNECTING, L_HANDSHAKE, L_ERROR, L_OFFLINE,       /* the word in the header, next to the dot */
    L_MSG_ONE, L_MSG_MANY,                                         /* "3 messages" in the header */
    L_MORE,                                                        /* list footer "v 4 more" */
    L_PLACEHOLDER, L_NEWCHAT_HINT,                                 /* the input box when empty */
    L_ESC_AGAIN, L_NEWCHAT_STATUS, L_HINT_INPUT, L_HINT_LIST,      /* status line, right half */
    L_HELP_TITLE,
    L_HELP_FIRST,                                                  /* the help lines, L_HELP_N of them, the last is the button */
    L_HELP_UPDOWN = L_HELP_FIRST + 1, L_HELP_PAGE, L_HELP_RETURN, L_HELP_LEFTRIGHT, L_HELP_DELETE, L_HELP_INSERT,
    L_HELP_NEWCHAT, L_HELP_ESC, L_HELP_QUIT, L_HELP_HELP, L_HELP_LANG, L_HELP_WIPE,
    L_WIPE_ASK,                                                    /* the question on the button */
    /* ---- bench/wa_probe_amiga.c (UTF-8) ---- */
    L_YOU,                                                         /* the self chat's name */
    L_CONN_TLS, L_CONN_WS, L_CONN_NOISE_LOGIN, L_CONN_NOISE_PAIR, L_CONN_LOGGED_IN, L_CONN_ONLINE, L_CONN_CLOSED, L_CONN_ERROR,
    L_KEYS_COMPUTING, L_END_DONE, L_END_ABORT, L_END_KEY, L_ENTROPY, L_WAIT_STACK, L_WAIT_CLOCK, L_OFFLINE_TEST, L_DNS, L_TCP_TO,
    L_HISTORY_WIPED, L_HISTORY_NOT_WIPED,
    L_CONSOLE_HINT,
    /* ---- tests/wa_probe_core.c (ASCII): media placeholders, they travel like text (store, GUI) ---- */
    L_PH_IMAGE, L_PH_VIDEO, L_PH_VOICE, L_PH_AUDIO, L_PH_STICKER, L_PH_DOCUMENT, L_PH_CONTACT, L_PH_LOCATION, L_PH_REACTION,
    L_COUNT
};
#define L_HELP_N (L_HELP_WIPE - L_HELP_FIRST + 1)

static const char *const lang_en[L_COUNT] = {
    "Today", "Yesterday",
    "online", "connecting", "handshake", "error", "offline",
    "message", "messages",
    "more",
    "Write a message ...", "New chat: number with country code, e.g. 4917...",
    "Esc again: quit", "New chat: number, Return. Esc", "F1 Help  Tab Chat list  Return", "F1 Help  Tab Input  Up/Down",
    "Tachyon - Keys",
    "Tab            Focus chat list <-> input",
    "Up / Down      Pick a chat (list), history (input)",
    "Shift+Up/Down  History page by page",
    "Return         Open the chat / send the message",
    "Left / Right   Cursor; with Shift: start / end",
    "Backspace, Del Delete a character",
    "F2             Insert / overwrite",
    "F3             New chat: type the phone number, Return",
    "Esc            Clear the input; twice: quit",
    "Amiga+Q        Quit",
    "F1 / Help      This help (any key closes it)",
    "D              Deutsch (Sprache umschalten)",
    "L              Delete all chats (names stay)",
    "Delete all chats? Names stay. Y = yes, anything else: no",
    "You",
    "TLS 1.3 to web.whatsapp.com ...", "WebSocket open, Noise XX ...", "Noise XX up, logging in ...", "Noise XX up, pairing ...",
    "logged in as :%u, passive", "web.whatsapp.com, Noise XX, online", "connection closed", "error: %s",
    "computing keys ...", "Done", "Aborted", "%s - any key closes", "Entropy: move the mouse, keys %u/256",
    "Waiting for the TCP/IP stack ...", "Waiting for the time (mini_ntp) ...", "Offline test: no connection", "DNS: web.whatsapp.com ...", "TCP to %s:443 ...",
    "History deleted", "History: files not deleted (%s)",
    ("Please wait. The 68000 is computing: identity, keys and prekeys take up to 60 s, then TLS about 32 s and Noise about 42 s\n"
     "per connection; a dot every 2 s means it is still going. For pairing the QR code appears on a screen of its own.\n"),
    "<IMAGE>", "<VIDEO>", "<VOICE MESSAGE>", "<AUDIO>", "<STICKER>", "<DOCUMENT>", "<CONTACT>", "<LOCATION>", "<REACTION>"
};

static const char *const lang_de[L_COUNT] = {
    "Heute", "Gestern",
    "online", "verbinde", "Handshake", "Fehler", "offline",
    "Nachricht", "Nachrichten",
    "weitere",
    "Nachricht schreiben ...", "Neuer Chat: Rufnummer mit Landesvorwahl, z.B. 4917...",
    "Esc nochmal: Beenden", "Neuer Chat: Nummer, Return. Esc", "F1 Hilfe  Tab Chatliste  Return", "F1 Hilfe  Tab Eingabe  Auf/Ab",
    "Tachyon - Tasten",
    "Tab            Fokus Chatliste <-> Eingabe",
    "Auf / Ab       Chat w\xE4hlen (Liste), Verlauf (Eingabe)",
    "Shift+Auf/Ab   Verlauf seitenweise bl\xE4ttern",
    "Return         Chat \xF6" "ffnen / Nachricht senden",
    "Links / Rechts Cursor, mit Shift: Anfang / Ende",
    "Backspace, Del Zeichen l\xF6schen",
    "F2             Einf\xFCgen / \xDC" "berschreiben",
    "F3             Neuer Chat: Rufnummer eingeben, Return",
    "Esc            Eingabe l\xF6schen, zweimal: Beenden",
    "Amiga+Q        Beenden",
    "F1 / Help      diese Hilfe (jede Taste schlie\xDFt sie)",
    "E              English (switch language)",
    "L              Alle Chats l\xF6schen (Namen bleiben)",
    "Alle Chats l\xF6schen? Namen bleiben. J = ja, sonst nein",
    "Du",
    "TLS 1.3 zu web.whatsapp.com ...", "WebSocket offen, Noise XX ...", "Noise XX steht, Anmeldung ...", "Noise XX steht, Pairing ...",
    "angemeldet als :%u, passiv", "web.whatsapp.com, Noise XX, online", "Verbindung beendet", "Fehler: %s",
    "Schl\xC3\xBCssel werden berechnet ...", "Ende", "Abbruch", "%s - Taste schlie\xC3\x9Ft", "Zufall: Maus bewegen, Tasten %u/256",
    "Warte auf den TCP/IP-Stack ...", "Warte auf die Uhrzeit (mini_ntp) ...", "Offline-Test: keine Verbindung", "DNS: web.whatsapp.com ...", "TCP zu %s:443 ...",
    "Historie gel\xC3\xB6scht", "Historie: Dateien nicht gel\xC3\xB6scht (%s)",
    ("Bitte warten. Der 68000 rechnet: Identitaet, Schluessel und Prekeys bis zu 60 s, dann TLS ca. 32 s und Noise ca. 42 s\n"
     "je Verbindung; ein Punkt alle 2 s heisst: es geht weiter. Beim Pairing erscheint der QR-Code auf einem eigenen Schirm.\n"),
    "<BILD>", "<VIDEO>", "<SPRACHNACHRICHT>", "<AUDIO>", "<STICKER>", "<DOKUMENT>", "<KONTAKT>", "<ORT>", "<REAKTION>"
};

static const char *const *lang_tab = lang_en;
static int lang_cur;                                               /* 0 English, 1 German */
#define T(id) (lang_tab[id])
#define LANG_DE 1
#define LANG_EN 0
static inline void lang_set(int de) { lang_cur = de ? 1 : 0; lang_tab = de ? lang_de : lang_en; }

#endif
