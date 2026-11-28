/*
 * Host test for the local store (proto/store.c): round trip through the two files, appends over several "starts",
 * status changes on tail entries, name precedence, chat eviction and tail limits, UTF-8 cuts, corrupted or truncated
 * chats file refused (nothing loaded), truncated log (references dropped), loading with a big scratch (one read)
 * and with none (one seek per message) giving the same messages. Files under build/ (STORE_DIR).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "store.h"

static int checks, fails;
static void check(int ok, const char *what) { checks++; if (!ok) { fails++; printf("FAIL: %s\n", what); } }

/* ---- stdio-backed io ------------------------------------------------------------------------------------------ */
static char dir[512];
static int reads, appends, replaces;
static const char *path(int file) { static char p[600]; snprintf(p, sizeof p, "%s/store_test.%s", dir, file == STORE_FILE_CHATS ? "chats" : "msgs"); return p; }
static int32_t io_size(void *ctx, int file)
{
    FILE *f = fopen(path(file), "rb"); long n; (void)ctx;
    if (!f) return -1;
    fseek(f, 0, SEEK_END); n = ftell(f); fclose(f);
    return (int32_t)n;
}
static int32_t io_read(void *ctx, int file, uint32_t off, void *buf, uint32_t n)
{
    FILE *f = fopen(path(file), "rb"); size_t got; (void)ctx;
    reads++;
    if (!f) return -1;
    fseek(f, (long)off, SEEK_SET); got = fread(buf, 1, n, f); fclose(f);
    return (int32_t)got;
}
static int io_append(void *ctx, int file, const void *buf, uint32_t n)
{
    FILE *f = fopen(path(file), "ab"); size_t w; (void)ctx;
    appends++;
    if (!f) return -1;
    w = fwrite(buf, 1, n, f); fclose(f);
    return w == n ? 0 : -1;
}
static int io_replace(void *ctx, int file, const void *buf, uint32_t n)
{
    char tmp[700]; FILE *f; size_t w; (void)ctx;
    replaces++;
    snprintf(tmp, sizeof tmp, "%s.tmp", path(file));
    f = fopen(tmp, "wb"); if (!f) return -1;
    w = fwrite(buf, 1, n, f); fclose(f);
    if (w != n) return -1;
    return rename(tmp, path(file)) == 0 ? 0 : -1;
}
static const store_io io = { 0, io_size, io_read, io_append, io_replace };
static void wipe(void) { remove(path(0)); remove(path(1)); }
static void corrupt(int file, long off, int xor_byte, long truncate_to)
{
    FILE *f = fopen(path(file), "rb"); static unsigned char b[1 << 16]; size_t n;
    n = fread(b, 1, sizeof b, f); fclose(f);
    if (off >= 0 && (size_t)off < n) b[off] ^= (unsigned char)xor_byte;
    if (truncate_to >= 0 && (size_t)truncate_to < n) n = (size_t)truncate_to;
    f = fopen(path(file), "wb"); fwrite(b, 1, n, f); fclose(f);
}

/* ---- the loader's sink: everything into a flat list ------------------------------------------------------------ */
typedef struct got { int chat; uint32_t ref, ts, len; int from_me, status, source, kind; char text[STORE_TEXT_MAX + 1]; } got;
static got g[STORE_CHATS_MAX * STORE_TAIL + 8]; static int ng;
static int sink(void *ctx, int chat, uint32_t ref, int from_me, uint32_t ts, int status, int source, int kind, const char *text, uint32_t len)
{
    (void)ctx;
    if (ng >= (int)(sizeof g / sizeof g[0])) return 0;
    g[ng].chat = chat; g[ng].ref = ref; g[ng].ts = ts; g[ng].len = len; g[ng].from_me = from_me; g[ng].status = status; g[ng].source = source; g[ng].kind = kind;
    memcpy(g[ng].text, text, len); g[ng].text[len] = 0; ng++;
    return 1;
}
static int find_got(int chat, const char *text) { int i; for (i = 0; i < ng; i++) if (g[i].chat == chat && !strcmp(g[i].text, text)) return i; return -1; }

static store S, T;                                   /* two instances: "this start" and "the next start" */
static uint8_t scratch[32768];

int main(int argc, char **argv)
{
    int c0, c1, c2, c3, i, r, n; uint32_t ref0, ref1, ref2, ref_old = 0; char jid[64], text[600], name[80];
    snprintf(dir, sizeof dir, "%s", argc > 1 ? argv[1] : "build");
    wipe();

    /* A. first start: nothing on disk */
    r = store_open(&S, &io);
    check(r == 0 && S.n == 0 && S.log_len == 0, "A1 first start: empty store");
    check(store_load_tail(&S, scratch, sizeof scratch, sink, 0) == 0 && ng == 0, "A2 nothing to load");
    check(store_chat_get(&S, "", "", 0) == STORE_ERR_ARG, "A3 a chat needs an address");
    c0 = store_chat_get(&S, "4917612345678", "", 0);
    c1 = store_chat_get(&S, "", "98765432109876", 0);           /* LID only, number unknown yet */
    c2 = store_chat_get(&S, "120363012345678901", "", 1);
    check(c0 == 0 && c1 == 1 && c2 == 2 && S.n == 3, "A4 three chats created in order");
    check(store_chat_find(&S, "4917612345678", "") == c0 && store_chat_find(&S, "", "98765432109876") == c1 && store_chat_find(&S, "1", "2") < 0, "A5 find by number, by LID, none");
    check(store_chat_get(&S, "4917612345678", "11111111111111", 0) == c0 && !strcmp(S.chat[c0].lid, "11111111111111"), "A6 a known chat learns its LID");
    check(store_chat_get(&S, "4915112345678", "98765432109876", 0) == c1 && !strcmp(S.chat[c1].user, "4915112345678"), "A7 a LID chat learns its number");
    check(store_chat_find(&S, "", "11111111111111") == c0, "A8 found by the learned LID");
    store_chat_jid(&S, c0, jid, sizeof jid); check(!strcmp(jid, "4917612345678@s.whatsapp.net"), "A9 jid number form");
    store_chat_jid(&S, c2, jid, sizeof jid); check(!strcmp(jid, "120363012345678901@g.us"), "A10 jid group form");
    c3 = store_chat_get(&S, "", "22222222222222", 0);
    store_chat_jid(&S, c3, jid, sizeof jid); check(!strcmp(jid, "22222222222222@lid"), "A11 jid LID form when no number");
    check(store_chat_jid(&S, c0, jid, 10) == 0, "A12 jid buffer too small");
    /* names */
    check(store_chat_name(&S, c0, "Anna", STORE_NAME_PUSH) == 1 && !strcmp(S.chat[c0].name, "Anna") && S.chat[c0].name_src == STORE_NAME_PUSH, "A13 pushname set");
    check(store_chat_name(&S, c0, "Anna", STORE_NAME_PUSH) == 0, "A14 same name again: no change");
    check(store_chat_name(&S, c0, "Anna M.", STORE_NAME_PUSH) == 1, "A15 a changed pushname replaces the pushname");
    check(store_chat_name(&S, c0, "Anna M\xC3\xBCller", STORE_NAME_CONTACT) == 1 && S.chat[c0].name_src == STORE_NAME_CONTACT, "A16 address-book name replaces it");
    check(store_chat_name(&S, c0, "annamueller99", STORE_NAME_PUSH) == 0 && !strcmp(S.chat[c0].name, "Anna M\xC3\xBCller"), "A17 a pushname never overwrites the address-book name");
    check(store_chat_name(&S, c0, "", STORE_NAME_CONTACT) == 0 && store_chat_name(&S, 7, "x", STORE_NAME_PUSH) == 0 && store_chat_name(&S, c0, "x", 9) == 0, "A18 empty name, unknown chat, bad source ignored");
    memset(name, 'a', 37); memcpy(name + 37, "\xC3\xB6\xC3\xBC", 4); name[41] = 0;    /* 37 + ö + ü = 41 bytes: the ü does not fit 40 */
    check(store_chat_name(&S, c1, name, STORE_NAME_SYNC) == 1 && strlen(S.chat[c1].name) == 39, "A19 name cut at a code point (39 bytes)");
    /* messages */
    check(store_add(&S, c0, 0, 1795780800u, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, "Hallo Amiga", 11, &ref0) == 0 && ref0 == 0, "A20 first message at offset 0");
    check(store_add(&S, c0, 1, 1795780900u, STORE_ST_PENDING, STORE_SRC_LOCAL, STORE_KIND_TEXT, "Hallo Anna", 10, &ref1) == 0 && ref1 == 19, "A21 second at 8 + 11");
    check(S.chat[c0].n_tail == 2 && S.chat[c0].last_ts == 1795780900u && S.log_len == 37 && S.buf_len == 37 && appends == 0, "A22 buffered, nothing written yet");
    check(store_set_status(&S, c0, ref1, STORE_ST_SENT) == 1 && S.chat[c0].tail[1].status == STORE_ST_SENT, "A23 status on the tail entry");
    check(store_set_status(&S, c0, 12345, STORE_ST_SENT) == 0, "A24 unknown reference");
    check(store_add(&S, c2, 0, 1795780700u, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_MEDIA, "[Bild]", 6, &ref2) == 0, "A25 group placeholder");
    check(store_add(&S, 9, 0, 1, 0, 0, 0, "x", 1, 0) == STORE_ERR_ARG, "A26 message for an unused chat refused");
    store_chat_unread(&S, c0, 3);
    check(store_dirty(&S) && store_flush(&S) == 0 && !store_dirty(&S) && appends == 1 && replaces == 1, "A27 flush: one append, one chats file");
    check(io_size(0, STORE_FILE_MSGS) == (int32_t)S.log_len && io_size(0, STORE_FILE_CHATS) == STORE_HDR_SIZE + 4 * STORE_REC_SIZE + 4, "A28 file sizes");
    check(store_flush(&S) == 0 && appends == 1 && replaces == 1, "A29 a second flush writes nothing");

    /* B. next start: everything back */
    r = store_open(&T, &io);
    check(r == 4 && T.n == 4 && T.log_len == S.log_len && !T.log_truncated, "B1 four chats loaded, log length known");
    check(!strcmp(T.chat[c0].user, "4917612345678") && !strcmp(T.chat[c0].lid, "11111111111111") && !strcmp(T.chat[c0].name, "Anna M\xC3\xBCller") && T.chat[c0].name_src == STORE_NAME_CONTACT && T.chat[c0].unread == 3 && T.chat[c0].last_ts == 1795780900u, "B2 chat 0 fields");
    check(T.chat[c2].flags == STORE_FLAG_GROUP && T.chat[c3].user[0] == 0 && !strcmp(T.chat[c3].lid, "22222222222222"), "B3 group flag, LID-only chat");
    ng = 0; reads = 0;
    n = store_load_tail(&T, scratch, sizeof scratch, sink, 0);
    check(n == 3 && ng == 3 && reads == 1 && T.seeks == 0, "B4 three messages from one read");
    i = find_got(c0, "Hallo Amiga"); check(i >= 0 && g[i].ts == 1795780800u && !g[i].from_me && g[i].status == STORE_ST_READ && g[i].source == STORE_SRC_LOCAL && g[i].kind == STORE_KIND_TEXT && g[i].ref == ref0, "B5 message 1");
    i = find_got(c0, "Hallo Anna"); check(i >= 0 && g[i].from_me && g[i].status == STORE_ST_SENT && g[i].ref == ref1, "B6 message 2 with the updated status");
    i = find_got(c2, "[Bild]"); check(i >= 0 && g[i].kind == STORE_KIND_MEDIA, "B7 placeholder kind");
    check(g[0].chat == c0 && g[1].chat == c0 && g[2].chat == c2 && g[0].ts < g[1].ts, "B8 order: chat by chat, oldest first");
    ng = 0; reads = 0;
    n = store_load_tail(&T, 0, 0, sink, 0);
    check(n == 3 && reads == 3 && T.seeks == 3, "B9 without scratch: one read per message");
    i = find_got(c0, "Hallo Anna"); check(i >= 0 && g[i].ts == 1795780900u, "B10 same content via seeks");

    /* C. appends across starts, a full tail, a text at the limit, a scratch smaller than the log */
    for (i = 0; i < 12; i++) {
        snprintf(text, sizeof text, "Nachricht %d", i);
        check(store_add(&T, c0, i & 1, 1795781000u + (uint32_t)i * 60, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, text, (uint32_t)strlen(text), i == 2 ? &ref_old : 0) == 0, "C1 add");
    }
    check(T.chat[c0].n_tail == STORE_TAIL && T.chat[c0].tail[0].off > ref1, "C2 the tail keeps the last 8, the first two fell out");
    check(store_set_status(&T, c0, ref1, STORE_ST_READ) == 0 && store_set_status(&T, c0, ref_old, STORE_ST_READ) == 0 && store_set_status(&T, c0, T.chat[c0].tail[0].off, STORE_ST_READ) == 1, "C3 statuses of fallen-out messages are gone, the oldest kept one still there");
    memset(text, 'x', 498); memcpy(text + 498, "\xC3\xA4\xC3\xB6", 4); text[502] = 0;      /* 502 bytes: cut to 500 lands inside ö -> 498 + ä = 500 */
    check(store_add(&T, c1, 0, 1795782000u, STORE_ST_READ, STORE_SRC_BOOTSTRAP, STORE_KIND_TEXT, text, 502, &ref2) == 0, "C4 long text");
    check(store_flush(&T) == 0, "C5 flush");
    r = store_open(&S, &io); ng = 0; reads = 0;
    n = store_load_tail(&S, scratch, 700, sink, 0);                 /* 700 bytes of scratch: the long record and the last short ones */
    check(r == 4 && n == 8 + 1 + 1 && reads >= 2 && S.seeks > 0 && S.seeks < (uint32_t)n, "C6 ten messages, some from the scratch, some by seek");
    i = find_got(c1, "");  (void)i;
    for (i = 0; i < ng; i++) if (g[i].chat == c1 && g[i].len == 500) break;
    check(i < ng && g[i].source == STORE_SRC_BOOTSTRAP && memcmp(g[i].text + 498, "\xC3\xA4", 2) == 0, "C7 text cut to 500 bytes at a code point, bootstrap source");
    check(find_got(c0, "Nachricht 4") >= 0 && find_got(c0, "Nachricht 11") >= 0 && find_got(c0, "Nachricht 3") < 0 && find_got(c0, "Hallo Amiga") < 0, "C8 chat 0 shows messages 4..11");
    ng = 0; n = store_load_tail(&S, scratch, sizeof scratch, sink, 0);
    check(n == 10 && S.loaded == 20 && find_got(c0, "Nachricht 4") >= 0, "C9 big scratch: same set");

    /* D. eviction: 32 chats, the 33rd replaces the oldest by last_ts */
    for (i = S.n; i < STORE_CHATS_MAX; i++) {
        snprintf(name, sizeof name, "49%012d", i);
        c3 = store_chat_get(&S, name, "", 0);
        check(c3 == i, "D1 slot in order");
        store_add(&S, c3, 0, 1795790000u + (uint32_t)i, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, "hi", 2, 0);
    }
    check(S.n == STORE_CHATS_MAX, "D2 full");
    store_add(&S, 2, 0, 1795700000u, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, "alt", 3, 0);   /* does not move last_ts back */
    check(S.chat[2].last_ts == 1795780700u, "D3 an older message leaves last_ts");
    c3 = store_chat_get(&S, "4999999999999", "", 0);
    check(c3 == 3 && !strcmp(S.chat[3].user, "4999999999999") && S.chat[3].lid[0] == 0 && S.chat[3].n_tail == 0 && S.chat[2].flags == STORE_FLAG_GROUP, "D4 the LID-only chat without messages (last_ts 0) was evicted, its slot reused, the group stays");
    check(store_flush(&S) == 0 && io_size(0, STORE_FILE_CHATS) == STORE_HDR_SIZE + 32 * STORE_REC_SIZE + 4, "D5 32 records");
    r = store_open(&T, &io);
    check(r == 32 && !strcmp(T.chat[3].user, "4999999999999") && !strcmp(T.chat[2].user, "120363012345678901"), "D6 reloaded");

    /* E. a buffer that fills: many adds before a flush force appends */
    appends = 0;
    for (i = 0; i < 60; i++) { memset(text, 'y', 100); text[100] = 0; store_add(&T, 0, 0, 1795800000u + (uint32_t)i, STORE_ST_READ, STORE_SRC_LOCAL, STORE_KIND_TEXT, text, 100, 0); }
    check(appends >= 2 && T.buf_len > 0, "E1 full buffer flushed itself, the rest waits");
    check(store_flush(&T) == 0 && T.buf_len == 0 && io_size(0, STORE_FILE_MSGS) == (int32_t)T.log_len, "E2 flushed, log length matches");

    /* F. damage: a flipped byte, a truncated chats file, a wrong version, a truncated log */
    corrupt(STORE_FILE_CHATS, 20, 0x01, -1);
    r = store_open(&S, &io);
    check(r == STORE_ERR_FORMAT && S.n == 0, "F1 flipped byte in a record: refused, nothing loaded");
    corrupt(STORE_FILE_CHATS, 20, 0x01, -1);                             /* back */
    check(store_open(&S, &io) == 32, "F2 restored file loads");
    corrupt(STORE_FILE_CHATS, -1, 0, STORE_HDR_SIZE + 31 * STORE_REC_SIZE + 4);
    check(store_open(&S, &io) == STORE_ERR_FORMAT, "F3 truncated chats file refused");
    store_open(&T, &io); /* T still has the content in memory? no: T.n is 0 now; rebuild from the flushed state: */
    check(T.n == 0, "F4 a refused file leaves the store empty");
    /* write a good file again from the loader's last good copy: reopen is impossible, so rebuild via a fresh store */
    wipe(); store_open(&S, &io);
    c0 = store_chat_get(&S, "4917612345678", "", 0); store_chat_name(&S, c0, "Anna", STORE_NAME_PUSH);
    store_add(&S, c0, 0, 1, STORE_ST_READ, 0, 0, "eins", 4, &ref0); store_add(&S, c0, 0, 2, STORE_ST_READ, 0, 0, "zwei", 4, &ref1); store_add(&S, c0, 0, 3, STORE_ST_READ, 0, 0, "drei", 4, &ref2);
    store_flush(&S);
    corrupt(STORE_FILE_CHATS, 4, 0x02, -1);
    check(store_open(&T, &io) == STORE_ERR_FORMAT, "F5 wrong version refused");
    corrupt(STORE_FILE_CHATS, 4, 0x02, -1);
    corrupt(STORE_FILE_MSGS, -1, 0, 18);                                 /* the log loses its last two records (the second one's header is cut) */
    r = store_open(&T, &io);
    check(r == 1 && T.log_truncated && T.refs_dropped == 2 && T.chat[0].n_tail == 1 && T.dirty, "F6 truncated log: two references dropped, store dirty");
    ng = 0; n = store_load_tail(&T, scratch, sizeof scratch, sink, 0);
    check(n == 1 && find_got(0, "eins") >= 0, "F7 the remaining message loads");
    check(store_add(&T, 0, 1, 4, STORE_ST_PENDING, 0, 0, "vier", 4, &ref2) == 0 && ref2 == 18 && store_flush(&T) == 0, "F8 appends continue at the real end");
    corrupt(STORE_FILE_MSGS, 1, 0x80, -1);                               /* the first record's flags byte flipped: still a record */
    corrupt(STORE_FILE_MSGS, 18, 0xff, -1);                              /* the new record's magic broken */
    store_open(&S, &io); ng = 0; n = store_load_tail(&S, scratch, sizeof scratch, sink, 0);
    check(n == 1 && S.bad_refs == 1 && find_got(0, "eins") >= 0, "F9 a record without magic is skipped and counted");
    /* an empty chats file and a chats file of garbage */
    { FILE *f = fopen(path(STORE_FILE_CHATS), "wb"); fclose(f); }
    check(store_open(&S, &io) == STORE_ERR_FORMAT, "F10 empty chats file refused");
    { FILE *f = fopen(path(STORE_FILE_CHATS), "wb"); fwrite("TCHT garbage garbage garbage", 1, 28, f); fclose(f); }
    check(store_open(&S, &io) == STORE_ERR_FORMAT, "F11 garbage refused");
    remove(path(STORE_FILE_CHATS));
    r = store_open(&S, &io);
    check(r == 0 && S.log_len == 30 && store_chat_get(&S, "4917612345678", "", 0) == 0, "F12 chats file gone, log kept: fresh chats, appends continue behind the old log");

    /* H. "Alle Chats löschen, Namen bleiben": log emptied, named chats stay name-only, revived by the next message */
    store_chat_name(&S, 0, "Anna", STORE_NAME_CONTACT); store_add(&S, 0, 0, 5, STORE_ST_READ, 0, 0, "vorher", 6, &ref0);
    c1 = store_chat_get(&S, "4915112345678", "77777777777777", 0); store_add(&S, c1, 1, 6, STORE_ST_SENT, 0, 0, "ohne Namen", 10, &ref1);
    c2 = store_chat_get(&S, "120363012345678901", "", 1); store_chat_name(&S, c2, "Stammtisch", STORE_NAME_SYNC); store_add(&S, c2, 0, 7, STORE_ST_READ, 0, 0, "Gruppe", 6, 0);
    store_chat_unread(&S, 0, 2); store_flush(&S);
    replaces = 0;
    check(store_wipe(&S) == STORE_OK && replaces == 2, "H1 wipe: two atomic replaces (log, then chats)");
    check(S.n == 2 && S.log_len == 0 && S.buf_len == 0 && !store_dirty(&S), "H2 two named chats remain, log and buffer empty");
    check(store_chat_nameonly(&S, 0) && !strcmp(S.chat[0].name, "Anna") && S.chat[0].name_src == STORE_NAME_CONTACT && !strcmp(S.chat[0].user, "4917612345678") && S.chat[0].n_tail == 0 && S.chat[0].unread == 0 && S.chat[0].last_ts == 0, "H3 chat 0: name, source and address kept, nothing else");
    check(!S.chat[c1].used && store_chat_find(&S, "4915112345678", "") < 0, "H4 the chat without a name is gone");
    check(store_chat_nameonly(&S, c2) && (S.chat[c2].flags & STORE_FLAG_GROUP) && !strcmp(S.chat[c2].name, "Stammtisch"), "H5 the group keeps name and group flag");
    check(io_size(0, STORE_FILE_MSGS) == 0 && io_size(0, STORE_FILE_CHATS) == STORE_HDR_SIZE + 2 * STORE_REC_SIZE + 4, "H6 log empty, chats file holds the two name-only records");
    r = store_open(&T, &io);
    check(r == 2 && T.log_len == 0 && !T.log_truncated && store_chat_nameonly(&T, 0) && store_chat_nameonly(&T, 1), "H7 reopen: two name-only chats");
    ng = 0; check(store_load_tail(&T, scratch, sizeof scratch, sink, 0) == 0 && ng == 0, "H8 nothing to load for name-only chats");
    c0 = store_chat_get(&T, "4917612345678", "", 0);
    check(c0 == 0 && !store_chat_nameonly(&T, 0) && !strcmp(T.chat[0].name, "Anna") && store_dirty(&T), "H9 the next message revives the chat with its name");
    check(store_add(&T, c0, 1, 8, STORE_ST_PENDING, 0, 0, "nachher", 7, &ref1) == 0 && ref1 == 0 && store_flush(&T) == 0, "H10 the log starts again at offset 0");
    r = store_open(&S, &io); ng = 0; n = store_load_tail(&S, scratch, sizeof scratch, sink, 0);
    check(r == 2 && n == 1 && find_got(0, "nachher") >= 0 && find_got(0, "vorher") < 0 && store_chat_nameonly(&S, 1) && !store_chat_nameonly(&S, 0), "H11 only the new message is back, the group still name-only");
    check(store_chat_get(&S, "4999000000001", "", 0) >= 0, "H12 a new chat finds a slot");
    check(store_wipe(&S) == STORE_OK && store_wipe(&S) == STORE_OK && io_size(0, STORE_FILE_MSGS) == 0 && S.n == 2, "H13 wiping twice keeps the two named chats, drops the nameless new one");

    /* G. sizes */
    check(STORE_REC_SIZE == 138 && STORE_IMG_MAX == 4432, "G1 record 138 bytes, image 4432");
    printf("store: %u bytes in memory (chats %u, buffer %u, image %u)\n", (unsigned)sizeof(store), (unsigned)sizeof(S.chat), STORE_BUF, STORE_IMG_MAX);

    wipe();
    printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
