/*
 * proto/histsync.c: the streaming HistorySync parser on the phone's bootstrap payload (tests/vectors/histsync_bootstrap.bin,
 * whatsmeow's own encoding, 144 KB zlib -> 555 KB, through wa_inflate_stream) against what tools/signalvectors -mode hist
 * says must be kept (tests/vectors/histsync_vectors.txt), in every chunking; then hand-built streams (proto/pb.h writer):
 * unknown fields of every wire type, names from name / displayName / pushname / nothing, LID conversations with pnJID,
 * more than 5 messages, equal timestamps, texts and names cut at a code point, deviceSentMessage wrappers, stubs and
 * reactions, empty conversations, more than 32 conversations, truncation and malformed lengths, and hs_find_payload on the
 * outer Message. ASan/UBSan.
 *   histsync_test tests/vectors/histsync_bootstrap.bin tests/vectors/histsync_vectors.txt
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "histsync.h"
#include "inflate.h"
#include "histfile.h"
#include "pb.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* ---- vectors (name=hex) ---- */
typedef struct { char name[64]; uint8_t *data; uint32_t len; } vec;
static vec vecs[2048]; static int nvecs;
static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static void load(const char *path)
{
    FILE *f = fopen(path, "r"); static char line[1 << 20];
    if (!f) { printf("cannot open %s\n", path); exit(2); }
    while (fgets(line, sizeof line, f)) {
        char *eq, *h; uint32_t i, n;
        if (line[0] == '#' || line[0] == '\n') continue;
        eq = strchr(line, '='); if (!eq) continue;
        *eq = 0; h = eq + 1; n = (uint32_t)strcspn(h, "\r\n"); h[n] = 0;
        strncpy(vecs[nvecs].name, line, 63);
        vecs[nvecs].len = n / 2; vecs[nvecs].data = malloc(n / 2 + 1);
        for (i = 0; i < n / 2; i++) vecs[nvecs].data[i] = (uint8_t)(hexval(h[2 * i]) * 16 + hexval(h[2 * i + 1]));
        vecs[nvecs].data[n / 2] = 0;
        nvecs++;
    }
    fclose(f);
}
static const vec *V(const char *name) { int i; for (i = 0; i < nvecs; i++) if (strcmp(vecs[i].name, name) == 0) return &vecs[i]; printf("missing vector %s\n", name); exit(1); }
static const char *S(const char *fmt, int i, int k) { static char n[8][64]; static int r; char *p = n[r++ & 7]; snprintf(p, 64, fmt, i, k); return p; }
static uint32_t U(const char *name) { const vec *v = V(name); return ((uint32_t)v->data[0] << 24) | ((uint32_t)v->data[1] << 16) | ((uint32_t)v->data[2] << 8) | v->data[3]; }
static const char *T(const char *name) { return (const char *)V(name)->data; }

static hs_result *find_chat_r; static hs_chat *find_chat(hs_result *r, const char *jid) { uint32_t i; for (i = 0; i < r->n_chats; i++) if (strcmp(r->chat[i].jid, jid) == 0) return &r->chat[i]; (void)find_chat_r; return 0; }

/* ---- a tiny encoder for the hand-built cases: nested messages built bottom-up, every writer on fresh arena memory ---- */
static uint8_t arena[6 << 20]; static uint32_t arena_pos;
typedef struct { uint8_t *p; uint32_t n; } blob;
static blob B(pb_writer *w) { blob b; b.p = w->p; b.n = w->len; return b; }
static void W(pb_writer *w, int lvl) { (void)lvl; if (arena_pos + 65536 > sizeof arena) { printf("arena\n"); exit(3); } pb_w_init(w, arena + arena_pos, 65536); arena_pos += 65536; }
static void arena_reset(void) { arena_pos = 0; }
static blob key_msg(int lvl, const char *jid, int from_me) { pb_writer w; W(&w, lvl); pb_w_str(&w, 1, jid); pb_w_bool(&w, 2, from_me); pb_w_str(&w, 3, "3EB0ABCDEF"); return B(&w); }
static blob text_msg(int lvl, const char *text, int ext) { pb_writer w, e; W(&w, lvl); if (ext) { W(&e, lvl + 1); pb_w_str(&e, 1, text); pb_w_bytes(&w, 6, e.p, e.len); } else pb_w_str(&w, 1, text); return B(&w); }
/* WebMessageInfo{key, message, ts[, stub]} */
static blob wmi(int lvl, const char *jid, int from_me, blob msg, uint32_t ts, uint32_t stub)
{
    pb_writer w; blob k = key_msg(lvl + 1, jid, from_me); W(&w, lvl);
    pb_w_bytes(&w, 1, k.p, k.n); if (msg.n) pb_w_bytes(&w, 2, msg.p, msg.n); pb_w_uint(&w, 3, ts); if (stub) pb_w_uint(&w, 24, stub);
    return B(&w);
}
/* HistorySyncMsg{message} appended as Conversation.messages (field 2) */
static void add_msg(pb_writer *conv, blob m) { pb_writer h; W(&h, 7); pb_w_bytes(&h, 1, m.p, m.n); pb_w_bytes(conv, 2, h.p, h.len); }
static hs_parser P; static hs_result R;
static int parse(const uint8_t *d, uint32_t n, uint32_t chunk)
{
    uint32_t o; hs_init(&P, &R);
    for (o = 0; o < n; o += chunk) if (!hs_feed(&P, d + o, n - o < chunk ? n - o : chunk)) return 0;
    return hs_finish(&P);
}

int main(int argc, char **argv)
{
    static uint8_t zbuf[1 << 20], flat[1 << 20], window[WA_INFLATE_WINDOW]; static hs_result ref; uint32_t zl, fl, ol; int i, k, e; FILE *f;
    if (argc < 3) { printf("usage: histsync_test <histsync_bootstrap.bin> <histsync_vectors.txt>\n"); return 2; }
    f = fopen(argv[1], "rb"); if (!f) { printf("cannot open %s\n", argv[1]); return 2; }
    zl = (uint32_t)fread(zbuf, 1, sizeof zbuf, f); fclose(f);
    load(argv[2]);

    /* ---- A: the bootstrap through inflate's window into the parser ---- */
    hs_init(&P, &R);
    e = wa_inflate_stream(zbuf, zl, window, hs_sink, &P, &ol);
    CHECK(e == WA_INFLATE_OK && hs_finish(&P));
    printf("bootstrap: %u -> %u bytes; %u conversations seen, %u kept, %u dropped (older), %u empty; %u messages seen, %u kept; %u pushnames, %u used; parser %u bytes, result %u bytes\n",
           zl, ol, R.conversations_seen, R.n_chats, R.chats_dropped, R.chats_empty, R.messages_seen, R.messages_kept, R.pushnames_seen, R.pushnames_used, (uint32_t)sizeof P, (uint32_t)sizeof R);
    CHECK(R.sync_type == 0 && R.conversations_seen == U("hist_nconv") && R.n_chats == HS_MAX_CHATS && R.chats_dropped == U("hist_nconv") - HS_MAX_CHATS && R.chats_empty == 0);
    for (i = 0; i < (int)U("hist_nconv"); i++) {
        hs_chat *c = find_chat(&R, T(S("hist_c%d_jid", i, 0)));
        if (i >= HS_MAX_CHATS) { CHECK(c == 0); continue; }             /* older than the 32 kept */
        CHECK(c != 0);
        if (!c) continue;
        CHECK(strcmp(c->name, T(S("hist_c%d_name", i, 0))) == 0);
        CHECK(strcmp(c->alt, T(S("hist_c%d_alt", i, 0))) == 0);
        CHECK(c->last_ts == U(S("hist_c%d_ts", i, 0)) && c->is_group == U(S("hist_c%d_group", i, 0)));
        CHECK(c->n == U(S("hist_c%d_n", i, 0)));
        if (c->name[0]) CHECK(c->name_src == (strncmp(c->name, "Push", 4) == 0 ? HS_NAME_PUSH : strncmp(c->name, "Anzeige", 7) == 0 ? HS_NAME_DISPLAY : HS_NAME_NAME)); else CHECK(c->name_src == HS_NAME_NONE);
        for (k = 0; k < c->n && k < (int)U(S("hist_c%d_n", i, 0)); k++) {
            const char *want = T(S("hist_c%d_m%d_text", i, k));
            CHECK(c->m[k].ts == U(S("hist_c%d_m%d_ts", i, k)) && c->m[k].from_me == U(S("hist_c%d_m%d_from", i, k)));
            CHECK(c->m[k].len == strlen(want) && strcmp(c->m[k].text, want) == 0 && c->m[k].len <= HS_TEXT_MAX);
            CHECK(c->m[k].kind == (want[0] == '[' ? HS_KIND_MEDIA : HS_KIND_TEXT));
            if (strcmp(c->m[k].text, want)) printf("  c%d m%d: got \"%s\" want \"%s\"\n", i, k, c->m[k].text, want);
        }
        if (strcmp(c->name, T(S("hist_c%d_name", i, 0)))) printf("  c%d: name \"%s\" want \"%s\"\n", i, c->name, T(S("hist_c%d_name", i, 0)));
    }
    ref = R;
    /* ---- B: the same bytes in other chunkings give the identical result ---- */
    e = wa_inflate(zbuf, zl, flat, sizeof flat, &fl); CHECK(e == WA_INFLATE_OK && fl == ol);
    { static const uint32_t chunks[] = { 1, 3, 17, 4096, 65536, 1 << 20 };
      for (i = 0; i < 6; i++) { CHECK(parse(flat, fl, chunks[i])); CHECK(memcmp(&R, &ref, sizeof R) == 0); } }
    /* truncated anywhere: never "complete" */
    for (i = 1; i < 6; i++) { CHECK(!parse(flat, fl * i / 6, 777)); }

    /* ---- C: hand-built streams ---- */
    {
        pb_writer hs, conv; blob m;
        arena_reset();
        /* C1: one conversation, 6 text messages (ts 100..600, the oldest first), unknown fields of every wire type everywhere */
        W(&conv, 1);
        pb_w_str(&conv, 1, "4917600000001@s.whatsapp.net");
        pb_w_uint(&conv, 99, 12345); pb_w_tag(&conv, 98, PB_FIXED64); pb_w_raw(&conv, (const uint8_t *)"12345678", 8); pb_w_tag(&conv, 97, PB_FIXED32); pb_w_raw(&conv, (const uint8_t *)"1234", 4);
        pb_w_bytes(&conv, 96, arena + (4 << 20), 3000);
        for (k = 1; k <= 6; k++) { char t[32]; snprintf(t, sizeof t, "Text %d", k); m = wmi(2, "4917600000001@s.whatsapp.net", k & 1, text_msg(3, t, k == 3), 100u * k, 0); add_msg(&conv, m); }
        pb_w_uint(&conv, 5, 650); pb_w_str(&conv, 13, "Anna"); pb_w_str(&conv, 42, "111222333444555@lid"); pb_w_bool(&conv, 16, 1);
        W(&hs, 0); pb_w_uint(&hs, 1, 0); pb_w_uint(&hs, 55, 7); pb_w_bytes(&hs, 9, (const uint8_t *)"secretsecretsecretsecretsecret12", 32); pb_w_bytes(&hs, 2, conv.p, conv.len);
        CHECK(parse(hs.p, hs.len, 5) && R.n_chats == 1 && R.messages_seen == 6 && R.chat[0].n == 5);
        CHECK(strcmp(R.chat[0].jid, "4917600000001@s.whatsapp.net") == 0 && strcmp(R.chat[0].alt, "111222333444555") == 0 && strcmp(R.chat[0].name, "Anna") == 0 && R.chat[0].name_src == HS_NAME_NAME);
        CHECK(R.chat[0].last_ts == 650 && R.chat[0].archived == 1 && !R.chat[0].is_group);
        CHECK(R.chat[0].m[0].ts == 200 && strcmp(R.chat[0].m[0].text, "Text 2") == 0 && R.chat[0].m[4].ts == 600 && strcmp(R.chat[0].m[4].text, "Text 6") == 0);
        CHECK(R.chat[0].m[1].ts == 300 && strcmp(R.chat[0].m[1].text, "Text 3") == 0 && R.chat[0].m[1].from_me == 1 && R.chat[0].m[0].from_me == 0);   /* the extendedTextMessage one */
        arena_reset();
        /* C2: newest first, equal timestamps keep stream order, placeholders, a stub and a reaction are skipped */
        W(&conv, 1); pb_w_str(&conv, 1, "120363000000000001@g.us");
        add_msg(&conv, wmi(2, "120363000000000001@g.us", 0, text_msg(3, "neu", 0), 900, 0));
        add_msg(&conv, wmi(2, "120363000000000001@g.us", 0, text_msg(3, "gleich A", 0), 800, 0));
        add_msg(&conv, wmi(2, "120363000000000001@g.us", 1, text_msg(3, "gleich B", 0), 800, 0));
        { pb_writer im; W(&im, 3); pb_w_str(&im, 3, "https://mmg.whatsapp.net/x"); { pb_writer mm; W(&mm, 4); pb_w_bytes(&mm, 3, im.p, im.len); add_msg(&conv, wmi(2, "g", 0, B(&mm), 700, 0)); } }
        { pb_writer mm; W(&mm, 4); pb_w_bytes(&mm, 46, (const uint8_t *)"\x12\x04\xf0\x9f\x91\x8d", 6); add_msg(&conv, wmi(2, "g", 0, B(&mm), 650, 0)); }   /* reaction */
        { blob none; none.n = 0; none.p = 0; add_msg(&conv, wmi(2, "g", 0, none, 640, 39)); }                                                    /* stub */
        add_msg(&conv, wmi(2, "g", 0, text_msg(3, "alt", 0), 600, 0));
        pb_w_str(&conv, 13, "Stammtisch");
        W(&hs, 0); pb_w_uint(&hs, 1, 0); pb_w_bytes(&hs, 2, conv.p, conv.len);
        { pb_writer pn; W(&pn, 1); pb_w_str(&pn, 1, "120363000000000001@g.us"); pb_w_str(&pn, 2, "falsch"); pb_w_bytes(&hs, 7, pn.p, pn.len); }
        CHECK(parse(hs.p, hs.len, 1) && R.n_chats == 1 && R.messages_seen == 7 && R.chat[0].n == 5 && R.chat[0].is_group);
        CHECK(strcmp(R.chat[0].name, "Stammtisch") == 0 && R.pushnames_seen == 1 && R.pushnames_used == 0);
        CHECK(R.chat[0].m[0].ts == 600 && strcmp(R.chat[0].m[0].text, "alt") == 0);
        CHECK(R.chat[0].m[1].ts == 700 && R.chat[0].m[1].kind == HS_KIND_MEDIA && strcmp(R.chat[0].m[1].text, "[Bild]") == 0);
        CHECK(R.chat[0].m[2].ts == 800 && strcmp(R.chat[0].m[2].text, "gleich A") == 0 && R.chat[0].m[3].ts == 800 && strcmp(R.chat[0].m[3].text, "gleich B") == 0);
        CHECK(R.chat[0].m[4].ts == 900 && strcmp(R.chat[0].m[4].text, "neu") == 0 && R.chat[0].last_ts == 900);
        arena_reset();
        /* C3: a LID conversation naming its number, displayName, a long name and a text cut at a code point, a deviceSentMessage wrapper,
               a nameless conversation named by a pushname (matched through its LID), a nameless one without any, an empty one */
        {
            char longname[80], longtext[200]; pb_writer c2, c3, c4, pn1, pn2;
            memset(longname, 'n', sizeof longname); memcpy(longname + 37, "\xc3\xa4\xc3\xb6\xc3\xbc", 6); longname[79] = 0;      /* ä at 37-38, ö at 39-40: 40 bytes would split it */
            for (i = 0; i < 199; i++) longtext[i] = (char)('a' + i % 26); memcpy(longtext + 158, "\xe2\x82\xac", 3); longtext[199] = 0;   /* € at 158..160: cut */
            W(&conv, 1); pb_w_str(&conv, 1, "999888777666555@lid"); pb_w_str(&conv, 39, "4917600000002@s.whatsapp.net"); pb_w_str(&conv, 38, longname);
            { pb_writer inner, dsm, outer; W(&inner, 4); pb_w_str(&inner, 1, longtext); W(&dsm, 5); pb_w_str(&dsm, 1, "x@s.whatsapp.net"); pb_w_bytes(&dsm, 2, inner.p, inner.len); W(&outer, 6); pb_w_bytes(&outer, 31, dsm.p, dsm.len);
              add_msg(&conv, wmi(2, "999888777666555@lid", 1, B(&outer), 1000, 0)); }
            W(&c2, 2); pb_w_str(&c2, 1, "4917600000003@s.whatsapp.net"); pb_w_str(&c2, 42, "123123123123123@lid"); add_msg(&c2, wmi(3, "a", 0, text_msg(4, "hi", 0), 2000, 0));
            W(&c3, 5); pb_w_str(&c3, 1, "4917600000004@s.whatsapp.net"); add_msg(&c3, wmi(3, "b", 0, text_msg(4, "hallo", 1), 3000, 0));
            W(&c4, 6); pb_w_str(&c4, 1, "4917600000005@s.whatsapp.net"); pb_w_str(&c4, 13, "Leer"); pb_w_uint(&c4, 5, 4000);
            W(&hs, 0); pb_w_uint(&hs, 1, 0); pb_w_bytes(&hs, 2, conv.p, conv.len); pb_w_bytes(&hs, 2, c2.p, c2.len); pb_w_bytes(&hs, 2, c3.p, c3.len); pb_w_bytes(&hs, 2, c4.p, c4.len);
            W(&pn1, 7); pb_w_str(&pn1, 1, "123123123123123@lid"); pb_w_str(&pn1, 2, "Via LID"); pb_w_bytes(&hs, 7, pn1.p, pn1.len);
            W(&pn2, 7); pb_w_str(&pn2, 1, "4917600000002@s.whatsapp.net"); pb_w_str(&pn2, 2, "nicht nehmen"); pb_w_bytes(&hs, 7, pn2.p, pn2.len);
            CHECK(parse(hs.p, hs.len, 13) && R.n_chats == 3 && R.chats_empty == 1 && R.conversations_seen == 4);
            CHECK(strcmp(R.chat[0].jid, "4917600000002@s.whatsapp.net") == 0 && strcmp(R.chat[0].alt, "999888777666555") == 0 && R.chat[0].name_src == HS_NAME_DISPLAY);
            CHECK(strlen(R.chat[0].name) == 39 && R.chat[0].name[37] == (char)0xc3 && R.chat[0].name[38] == (char)0xa4);   /* cut before the split ö */
            CHECK(R.chat[0].n == 1 && R.chat[0].m[0].len == 158 && R.chat[0].m[0].from_me && memcmp(R.chat[0].m[0].text, longtext, 158) == 0 && R.chat[0].m[0].text[158] == 0);
            CHECK(strcmp(R.chat[1].name, "Via LID") == 0 && R.chat[1].name_src == HS_NAME_PUSH && strcmp(R.chat[1].alt, "123123123123123") == 0);
            CHECK(R.chat[2].name[0] == 0 && R.chat[2].name_src == HS_NAME_NONE && strcmp(R.chat[2].m[0].text, "hallo") == 0);
            CHECK(R.pushnames_seen == 2 && R.pushnames_used == 1);
        }
        arena_reset();
        /* C4: 40 conversations, the newest 32 are kept whatever the order; the parser's 32-slot result */
        W(&hs, 0); pb_w_uint(&hs, 1, 0);
        for (i = 0; i < 40; i++) { char j[48]; uint32_t ts = 100000 + (uint32_t)((i * 7) % 40) * 10; uint32_t keep = arena_pos; snprintf(j, sizeof j, "4917600%06d@s.whatsapp.net", i); W(&conv, 1); pb_w_str(&conv, 1, j); add_msg(&conv, wmi(2, j, 0, text_msg(3, "x", 0), ts, 0)); pb_w_bytes(&hs, 2, conv.p, conv.len); arena_pos = keep; }
        CHECK(parse(hs.p, hs.len, 100) && R.n_chats == 32 && R.chats_dropped == 8);
        { uint32_t min = 0xffffffffu, j; for (j = 0; j < R.n_chats; j++) if (R.chat[j].last_ts < min) min = R.chat[j].last_ts; CHECK(min == 100000 + 8 * 10); }
        arena_reset();
        /* C5: malformed: a length past the end of its message, a wire type 6, a 12-byte varint; deep nesting does not overflow */
        { uint8_t bad[] = { 0x08, 0x00, 0x12, 0x05, 0x0a, 0x09, 'a', 'b', 'c' }; CHECK(!parse(bad, sizeof bad, 1) && P.error == HS_ERR_LENGTH); }
        { uint8_t bad[] = { 0x08, 0x00, 0x16, 0x00 }; CHECK(!parse(bad, sizeof bad, 2) && P.error == HS_ERR_WIRE); }
        { uint8_t bad[] = { 0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 }; CHECK(!parse(bad, sizeof bad, 3) && P.error == HS_ERR_VARINT); }
        { pb_writer a, b; int d; blob in = text_msg(7, "tief", 0);
          for (d = 0; d < 12; d++) { W(&a, 6); pb_w_str(&a, 1, "x@s.whatsapp.net"); pb_w_bytes(&a, 2, in.p, in.n); W(&b, 5 - (d & 1)); pb_w_bytes(&b, 31, a.p, a.len); in = B(&b); }
          W(&conv, 1); pb_w_str(&conv, 1, "4917600000009@s.whatsapp.net"); add_msg(&conv, wmi(2, "x", 0, in, 5, 0));
          W(&hs, 0); pb_w_bytes(&hs, 2, conv.p, conv.len);
          CHECK(parse(hs.p, hs.len, 64) && R.n_chats == 0 && R.chats_empty == 1 && R.messages_seen == 1); }   /* too deep: the text is not reached, nothing crashes */
    }
    /* ---- D: hs_find_payload on the outer Message ---- */
    {
        arena_reset();
        pb_writer hn, pm, msg, dsm, outer; const uint8_t *pl; uint32_t pll, st; int pt;
        W(&hn, 1); pb_w_uint(&hn, 6, 0); pb_w_uint(&hn, 7, 1); pb_w_bytes(&hn, 11, zbuf, 1000);
        W(&pm, 2); pb_w_uint(&pm, 2, 5); pb_w_bytes(&pm, 6, hn.p, hn.len);
        W(&msg, 3); pb_w_bytes(&msg, 12, pm.p, pm.len);
        CHECK(hs_find_payload(msg.p, msg.len, &pl, &pll, &st, &pt) && pll == 1000 && memcmp(pl, zbuf, 1000) == 0 && st == 0 && pt == 5);
        W(&dsm, 4); pb_w_str(&dsm, 1, "x@s.whatsapp.net"); pb_w_bytes(&dsm, 2, msg.p, msg.len); W(&outer, 5); pb_w_bytes(&outer, 31, dsm.p, dsm.len);
        CHECK(hs_find_payload(outer.p, outer.len, &pl, &pll, &st, &pt) && pll == 1000 && pt == 5);
        W(&pm, 2); pb_w_uint(&pm, 2, 6); W(&msg, 3); pb_w_bytes(&msg, 12, pm.p, pm.len);
        CHECK(!hs_find_payload(msg.p, msg.len, &pl, &pll, &st, &pt) && pt == 6);
        W(&hn, 1); pb_w_uint(&hn, 6, 3); pb_w_str(&hn, 5, "/v/t62.7118-24/x"); W(&pm, 2); pb_w_uint(&pm, 2, 5); pb_w_bytes(&pm, 6, hn.p, hn.len); W(&msg, 3); pb_w_bytes(&msg, 12, pm.p, pm.len);
        CHECK(!hs_find_payload(msg.p, msg.len, &pl, &pll, &st, &pt) && pt == 5 && st == 3);   /* a notification without inline payload (blob download): not handled */
        W(&msg, 3); pb_w_str(&msg, 1, "nur Text");
        CHECK(!hs_find_payload(msg.p, msg.len, &pl, &pll, &st, &pt) && pt == -1);
    }
    /* ---- E: the history file: the bootstrap's result written, read back, compared ---- */
    {
        static uint8_t file[HF_ALL_MAX + 512]; static hs_result back; uint32_t n, i2, k2, kept = 0; int rc;
        hf_reader rd;
        int chat_cb(void *ctx, uint32_t idx, const char *jid, const char *alt, const char *name, uint32_t ts, int grp, int arch, int src);
        int msg_cb(void *ctx, uint32_t idx, uint32_t ts, int from_me, int kind, const char *text, uint32_t len);
        for (i2 = 0; i2 < ref.n_chats; i2++) kept += ref.chat[i2].n;    /* messages_kept also counts the ones evicted later */
        n = hf_write_all(file, sizeof file, &ref);
        CHECK(n > 10000 && n <= HF_ALL_MAX);
        printf("history file: %u bytes for %u chats / %u messages (HF_ALL_MAX %u)\n", n, ref.n_chats, ref.messages_kept, (uint32_t)HF_ALL_MAX);
        memset(&back, 0, sizeof back); rd.ctx = &back; rd.chat = chat_cb; rd.msg = msg_cb;
        rc = hf_read(file, n, &rd);
        CHECK(rc == (int)(ref.n_chats + kept) && back.n_chats == ref.n_chats);
        for (i2 = 0; i2 < ref.n_chats; i2++) {
            const hs_chat *a = &ref.chat[i2], *b = &back.chat[i2];
            CHECK(strcmp(a->jid, b->jid) == 0 && strcmp(a->alt, b->alt) == 0 && strcmp(a->name, b->name) == 0 && a->last_ts == b->last_ts && a->n == b->n && a->is_group == b->is_group && a->archived == b->archived && a->name_src == b->name_src);
            for (k2 = 0; k2 < a->n; k2++) { CHECK(a->m[k2].ts == b->m[k2].ts && a->m[k2].from_me == b->m[k2].from_me && a->m[k2].kind == b->m[k2].kind && a->m[k2].len == b->m[k2].len && strcmp(a->m[k2].text, b->m[k2].text) == 0);
                if (a->m[k2].len != b->m[k2].len || strcmp(a->m[k2].text, b->m[k2].text)) printf("  chat %u msg %u: len %u/%u ts %u/%u \"%s\" / \"%s\"\n", i2, k2, a->m[k2].len, b->m[k2].len, a->m[k2].ts, b->m[k2].ts, a->m[k2].text, b->m[k2].text); }
        }
        CHECK(hf_write_all(file, 1000, &ref) == 0);                       /* too small a buffer: nothing */
        CHECK(hf_read(file, 0, &rd) == -1 && (file[0] ^= 1, hf_read(file, n, &rd) == -1) && (file[0] ^= 1, 1));
        /* cut short anywhere: everything before the cut record is delivered, nothing crashes */
        for (i2 = 1; i2 < n; i2 += n / 23 + 1) { memset(&back, 0, sizeof back); rc = hf_read(file, i2, &rd); CHECK(rc >= 0 && rc <= (int)(ref.n_chats + kept)); }
        /* appended: an unknown record type, a message for chat 0 and a new chat with a message, as a later session would write them
           (on a file of 31 chats, so the 32nd fits the test's result) */
        { uint8_t *p; hs_msg m; hs_chat c; uint32_t add; static hs_result ref31;
          ref31 = ref; ref31.n_chats = HS_MAX_CHATS - 1; kept -= ref.chat[HS_MAX_CHATS - 1].n;
          n = hf_write_all(file, sizeof file, &ref31); p = file + n;
          p[0] = 9; p[1] = 0; p[2] = 3; p[3] = p[4] = p[5] = 0xee; p += 6;
          memset(&m, 0, sizeof m); m.ts = 1800000000u; m.from_me = 1; m.kind = HS_KIND_TEXT; strcpy(m.text, "vom Amiga"); m.len = 9;
          add = hf_msg_record(p, 200, 0, &m); CHECK(add == 3 + 8 + 9); p += add;
          memset(&c, 0, sizeof c); strcpy(c.jid, "4917699999999@s.whatsapp.net"); strcpy(c.name, "Neu"); c.name_src = HS_NAME_PUSH; c.last_ts = 1800000001u;
          add = hf_chat_record(p, 200, &c); CHECK(add > 10); p += add;
          add = hf_msg_record(p, 200, ref31.n_chats, &m); p += add;
          memset(&back, 0, sizeof back);
          rc = hf_read(file, (uint32_t)(p - file), &rd);
          CHECK(rc == (int)(ref31.n_chats + kept) + 3 && back.n_chats == ref31.n_chats + 1);
          CHECK(back.chat[0].n == ref.chat[0].n + (ref.chat[0].n < HS_MSGS_PER_CHAT) && back.chat[0].m[back.chat[0].n - 1].ts == 1800000000u && strcmp(back.chat[0].m[back.chat[0].n - 1].text, "vom Amiga") == 0);   /* appended to chat 0 */
          CHECK(strcmp(back.chat[ref31.n_chats].jid, "4917699999999@s.whatsapp.net") == 0 && back.chat[ref31.n_chats].n == 1 && back.chat[ref31.n_chats].name_src == HS_NAME_PUSH); }
    }
    printf("%s: %d checks, %d failures\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails ? 1 : 0;
}

/* hf_read callbacks: rebuild an hs_result */
int chat_cb(void *ctx, uint32_t idx, const char *jid, const char *alt, const char *name, uint32_t ts, int grp, int arch, int src)
{
    hs_result *r = ctx; hs_chat *c;
    if (idx >= HS_MAX_CHATS) return 0;
    c = &r->chat[idx]; r->n_chats = idx + 1;
    strcpy(c->jid, jid); strcpy(c->alt, alt); strcpy(c->name, name); c->last_ts = ts; c->is_group = (uint8_t)grp; c->archived = (uint8_t)arch; c->name_src = (uint8_t)src;
    return 1;
}
int msg_cb(void *ctx, uint32_t idx, uint32_t ts, int from_me, int kind, const char *text, uint32_t len)
{
    hs_result *r = ctx; hs_chat *c; hs_msg *m; uint32_t i;
    if (idx >= r->n_chats) return 0;
    c = &r->chat[idx];
    if (c->n == HS_MSGS_PER_CHAT) { for (i = 1; i < HS_MSGS_PER_CHAT; i++) c->m[i - 1] = c->m[i]; c->n--; }
    m = &c->m[c->n++]; m->ts = ts; m->from_me = (uint8_t)from_me; m->kind = (uint8_t)kind; m->len = (uint8_t)len; memcpy(m->text, text, len); m->text[len] = 0;
    return 1;
}
