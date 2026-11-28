/*
 * Offline simulation of the pairing session in tests/wa_probe_core.c (make pair-sim): a fake WhatsApp server on a
 * fake WebSocket. The core is compiled with -DWA_PROBE_SIM and noise_transport_encrypt/decrypt renamed to the
 * pass-through stubs below (plaintext || 16 dummy tag bytes), so every frame the core sends can be decoded here and
 * every scripted server frame reaches the real pair_session() code: pair-device (the recorded IQ) -> ack expected ->
 * codes shown with short validity (rotation exercised: the "phone" scans the SECOND code) -> pair-success (synthetic,
 * signed for the fixed test identity by tools/pairvectors) -> pair-device-sign expected and checked -> stream:error 515
 * -> close -> the core wants to reconnect: the sim has no reconnect callback, so the session ends there with the
 * credentials complete. A second run feeds <success> to the login path. Also: wrong-secret pair-success -> error IQ
 * 401 and close; exhausted codes -> close without reconnect.
 *   wa_pair_sim <pair_device_iq.bin> <pair_success_iq.bin>
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pb.h"
#include <time.h>
#include <unistd.h>
#include "wa_probe_core.h"
#include "creds.h"
#include "wabinary.h"
#include "noise.h"
#include "prekeys.h"
#include "inflate.h"
#include "../proto/signal.h"
#include "histsync.h"
#include "ed25519.h"

int wa_probe_sim_pair(wa_probe_io *pio, const uint8_t *first_frame, uint32_t len);
int wa_probe_sim_login(wa_probe_io *pio, const uint8_t *first_frame, uint32_t len);
void test_identity(wa_identity *id);

/* pass-through "encryption" (the core's calls are renamed to these) */
void sim_encrypt(noise_transport *t, const uint8_t *pt, uint32_t len, uint8_t *ct) { (void)t; memmove(ct, pt, len); memset(ct + len, 0xee, 16); }
int  sim_decrypt(noise_transport *t, const uint8_t *ct, uint32_t len, uint8_t *pt) { (void)t; if (len < 16) return 0; memmove(pt, ct, len - 16); return 1; }

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

int wa_probe_sim_message_text(const uint8_t *p, uint32_t len, char *out, uint32_t cap, const uint8_t **utf8, uint32_t *utf8_len);

/* ---- message_text: texts, wrappers and media placeholders of a waE2E.Message (field numbers: WAWebProtobufsE2E.proto) ---- */
static void mt_check2(const uint8_t *msg, uint32_t len, int want_r, const char *want, const char *want_utf8, const char *what)
{
    char out[200]; const uint8_t *u; uint32_t ul; int r = wa_probe_sim_message_text(msg, len, out, sizeof out, &u, &ul);
    CHECK(r == want_r && strcmp(out, want) == 0 && (!r || (ul == strlen(want_utf8) && memcmp(u, want_utf8, ul) == 0)));   /* out: Latin-1 for the console; u: UTF-8 for on_text */
    if (r != want_r || strcmp(out, want) != 0) printf("           message_text(%s): r=%d \"%s\" (want \"%s\")\n", what, r, out, want);
}
static void mt_check(const uint8_t *msg, uint32_t len, int want_r, const char *want, const char *what) { mt_check2(msg, len, want_r, want, want, what); }
static void message_text_tests(void)
{
    static uint8_t inner[256], msg[300], wrap[320]; pb_writer w, m, o;
    /* imageMessage(3) with caption(3) */
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 1, (const uint8_t *)"https://mmg.whatsapp.net/x", 26); pb_w_bytes(&w, 3, (const uint8_t *)"Blick vom Balkon", 16);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 3, inner, w.len); mt_check(msg, m.len, 1, "<BILD> Blick vom Balkon", "image+caption");
    /* imageMessage(3) without caption */
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 2, (const uint8_t *)"image/jpeg", 10);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 3, inner, w.len); mt_check(msg, m.len, 1, "<BILD>", "image");
    /* videoMessage(9) with caption(3) */
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 3, (const uint8_t *)"Clip", 4);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 9, inner, w.len); mt_check(msg, m.len, 1, "<VIDEO> Clip", "video+caption");
    /* audioMessage(8): PTT(6) = 1 -> voice note, else audio */
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 2, (const uint8_t *)"audio/ogg; codecs=opus", 22); pb_w_uint(&w, 6, 1);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 8, inner, w.len); mt_check(msg, m.len, 1, "<SPRACHNACHRICHT>", "ptt");
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 2, (const uint8_t *)"audio/mp4", 9);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 8, inner, w.len); mt_check(msg, m.len, 1, "<AUDIO>", "audio");
    /* stickerMessage(26), documentMessage(7) with caption(20) and fileName(8), contactMessage(4) displayName(1), locationMessage(5) name(3), reactionMessage(46) text(2) */
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 2, (const uint8_t *)"image/webp", 10);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 26, inner, w.len); mt_check(msg, m.len, 1, "<STICKER>", "sticker");
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 8, (const uint8_t *)"rechnung.pdf", 12); pb_w_bytes(&w, 20, (const uint8_t *)"Rechnung November", 17);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 7, inner, w.len); mt_check(msg, m.len, 1, "<DOKUMENT> Rechnung November", "document+caption");
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 1, (const uint8_t *)"Betty", 5); pb_w_bytes(&w, 16, (const uint8_t *)"BEGIN:VCARD", 11);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 4, inner, w.len); mt_check(msg, m.len, 1, "<KONTAKT> Betty", "contact");
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 3, (const uint8_t *)"Hauptbahnhof", 12);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 5, inner, w.len); mt_check(msg, m.len, 1, "<ORT> Hauptbahnhof", "location");
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 2, (const uint8_t *)"\xf0\x9f\x91\x8d", 4);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 46, inner, w.len); mt_check2(msg, m.len, 1, "<REAKTION> ?", "<REAKTION> \xf0\x9f\x91\x8d", "reaction (emoji -> ? in Latin-1, UTF-8 kept for on_text)");
    /* wrappers: ephemeralMessage(40).message(1) around an image, deviceSentMessage(31).message(2) around a viewOnceMessageV2(55).message(1) around a video */
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 3, (const uint8_t *)"vergeht", 7);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 3, inner, w.len);
    pb_w_init(&o, wrap, sizeof wrap); pb_w_bytes(&o, 1, msg, m.len);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 40, wrap, o.len); mt_check(msg, m.len, 1, "<BILD> vergeht", "ephemeral(image)");
    pb_w_init(&w, inner, sizeof inner); pb_w_bytes(&w, 2, (const uint8_t *)"video/mp4", 9);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 9, inner, w.len);                       /* Message{videoMessage} */
    pb_w_init(&o, wrap, sizeof wrap); pb_w_bytes(&o, 1, msg, m.len);                       /* ViewOnceMessageV2{message} */
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 55, wrap, o.len);                       /* Message{viewOnceMessageV2} */
    pb_w_init(&o, wrap, sizeof wrap); pb_w_bytes(&o, 1, (const uint8_t *)"4917612345678@s.whatsapp.net", 28); pb_w_bytes(&o, 2, msg, m.len);   /* DeviceSentMessage */
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 31, wrap, o.len); mt_check(msg, m.len, 1, "<VIDEO>", "deviceSent(viewOnceV2(video))");
    /* plain text still wins, unknown fields keep the diagnostic line, a protocol message its type */
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 1, (const uint8_t *)"Hallo", 5); mt_check(msg, m.len, 1, "Hallo", "conversation");
    pb_w_init(&w, inner, sizeof inner); pb_w_uint(&w, 1, 7);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 99, inner, w.len); pb_w_bytes(&m, 35, inner, w.len); mt_check(msg, m.len, 0, "[no text; message fields 99,35]", "unknown");
    pb_w_init(&w, inner, sizeof inner); pb_w_uint(&w, 2, 5);
    pb_w_init(&m, msg, sizeof msg); pb_w_bytes(&m, 12, inner, w.len); mt_check(msg, m.len, 0, "[protocol message, type 5]", "protocol");
}

static struct timespec t0;
static uint32_t now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint32_t)((ts.tv_sec - t0.tv_sec) * 1000 + (ts.tv_nsec - t0.tv_nsec) / 1000000); }
static void log_line(void *ctx, const char *s) { (void)ctx; printf("+%7.2fs  %s\n", now_ms() / 1000.0, s); fflush(stdout); }

/* ---- the fake server ------------------------------------------------------------------------- */
static uint8_t *pd_frame, *ps_frame; static uint32_t pd_len, ps_len;
static uint8_t queue[16][4096]; static uint32_t qlen[16], qhead, qtail;           /* server -> client frames (decrypted node frames) */
static int coalesce;                                                              /* deliver the next N (2 by default) queued frames in ONE WebSocket message */
static int coalesce_n = 2;
static uint32_t fat_frame;                                                        /* F/G: a frame of this many bytes (longer than a TLS record) leads the message */
static int fat_batch; static uint32_t fat_first; static int enc_notice;      /* chat scenario: <notification type=encrypt><count value=2/> after the phone's messages -> upload as idle work */                                 /* F/G: the "offline batch" after <active/>: fat frame + 6 fat notifications in one message */
static uint32_t fat_size; static int fat_real;                                    /* the fat frame: a real 40 KB stanza (F, decoded and acknowledged) or garbage longer than the core's buffer (G, skipped) */
static uint8_t fatbuf[200000]; static uint32_t fat_len; static int fat_hist;       /* F: the encoded fat stanza; H: the phone's 144 KB history pkmsg */
static uint8_t big[262144]; static uint32_t big_len, big_off, rx_total;           /* the WebSocket message being served in chunks */
static uint32_t slow_chunk, slow_ms;                                              /* F: the message trickles in (chunk bytes every slow_ms), as the 68000's TLS layer delivers it */
static int closed_by_server, closed_after_queue, stage, codes_shown, ticks, pongs, keepalives, acks, signs, errors, closes;
static int counts, uploads, actives, stanza_acks, status_acks, upload_keys, bad_upload, fat_acked; static uint32_t rx_before_batch; static char ack_class[2][16], ack_id[2][16], ack_to[2][40];
static wa_prekeys prekeys; static int prekeys_saved; static void save_prekeys(void *ctx) { (void)ctx; prekeys_saved++; }
static uint32_t scan_at_code;                                                     /* which code the "phone" scans (1-based); 0 = never */
static uint32_t exp_first_ms = 3000, exp_next_ms = 1500;
static uint8_t sign_frame[2048]; static uint32_t sign_len;
static char err_code[8], err_text[32];
static uint8_t arena_mem[16384];

static void enqueue(const uint8_t *frame, uint32_t len) { memcpy(queue[qtail & 15], frame, len); qlen[qtail & 15] = len; qtail++; }
static void enqueue_node(const wab_node *n) { static uint8_t b[4096]; uint32_t l; if (wab_encode_frame(n, b, sizeof b, &l) == WAB_OK) enqueue(b, l); else CHECK(!"encode (queue frame)"); }

static void enqueue_result(const wab_value *id, const wab_node *child);
/* ---- E: the Signal vectors (tests/vectors/signal_vectors.txt, name=hex) and the fake phone ---- */
static char *vec_text; static uint32_t vec_len;
static uint32_t vec(const char *name, uint8_t *out, uint32_t cap)
{
    const char *p = vec_text, *e; uint32_t n = 0, k = strlen(name);
    while (p && p < vec_text + vec_len) {
        if (strncmp(p, name, k) == 0 && p[k] == '=') {
            p += k + 1;
            while (n < cap && isxdigit((unsigned char)p[0]) && isxdigit((unsigned char)p[1])) { unsigned v; sscanf(p, "%2x", &v); out[n++] = (uint8_t)v; p += 2; }
            return n;
        }
        e = strchr(p, '\n'); p = e ? e + 1 : 0;
    }
    return 0;
}
static int bundles, msgs, receipts, sessions_saved, phone_sent; static char msg_id[32]; static char rcpt_type[2][16], rcpt_id[2][16];
static char recv_text[2][200]; static int recv_n; static uint8_t enc_out[1400]; static uint32_t enc_out_len; static int enc_is_pk;
static sig_store sessions;
static void save_sessions(void *ctx) { (void)ctx; sessions_saved++; }
static void chat_recv(void *ctx, const char *from, const char *text)
{
    (void)ctx; CHECK(strcmp(from, "4917612345678:0") == 0);
    if (recv_n < 2) snprintf(recv_text[recv_n], sizeof recv_text[0], "%s", text);
    recv_n++;
}
/* the chat interface's callbacks (bench/wa_probe_amiga.c sets them; here they only record what the core reports) */
static int gui_sim;                                   /* 1 = the fake server also sends a read receipt for our message */
/* H: the history bootstrap's result and progress */
static int hist_cb_n, hist_pct_n, hist_pct_last, hist_pct_phase_bad, hist_allocs, hist_frees; static uint32_t hist_cb_chats, hist_cb_msgs, hist_cb_type, hist_cb_ms; static char hist_c0_jid[48], hist_c0_name[48], hist_c0_text[200];
static void *sim_hist_alloc(void *ctx, uint32_t n) { (void)ctx; hist_allocs++; return malloc(n); }
static void sim_hist_free(void *ctx, void *p, uint32_t n) { (void)ctx; (void)n; hist_frees++; free(p); }
static void sim_on_progress(void *ctx, int phase, uint32_t pct) { (void)ctx; hist_pct_n++; if (phase == WA_HIST_PARSE && (int)pct < hist_pct_last) hist_pct_phase_bad++; if (phase == WA_HIST_PARSE) hist_pct_last = (int)pct; if (phase == WA_HIST_DONE) hist_pct_last = (int)pct; }
static void sim_on_history(void *ctx, const hs_result *r, uint32_t sync_type, uint32_t d_ms)
{
    uint32_t i; (void)ctx;
    hist_cb_n++; hist_cb_chats = r->n_chats; hist_cb_type = sync_type; hist_cb_ms = d_ms; hist_cb_msgs = 0;
    for (i = 0; i < r->n_chats; i++) hist_cb_msgs += r->chat[i].n;
    if (r->n_chats) { snprintf(hist_c0_jid, sizeof hist_c0_jid, "%s", r->chat[0].jid); snprintf(hist_c0_name, sizeof hist_c0_name, "%s", r->chat[0].name); snprintf(hist_c0_text, sizeof hist_c0_text, "%s", r->chat[0].n ? r->chat[0].m[r->chat[0].n - 1].text : ""); }
}
static int st_n; static int st_seq[16]; static uint32_t tm_last, tm_n;
static int txt_n; static char txt_user[32], txt_name[32], txt_utf8[2][200]; static uint32_t txt_ts, txt_dev; static int txt_lid;
static int snt_n, snt_ok; static char snt_id[2][32], snt_text[2][64]; static int ack_n, ack_st[8]; static char gack_id[8][32]; static int cit_calls;
static void gui_on_state(void *ctx, int state, const char *detail) { (void)ctx; (void)detail; if (st_n < 16) st_seq[st_n] = state; st_n++; }
static void gui_on_time(void *ctx, uint32_t t) { (void)ctx; tm_last = t; tm_n++; }
static void gui_on_text(void *ctx, const char *user, uint32_t device, int lid, const char *pushname, uint32_t ts, const char *utf8, uint32_t len)
{
    (void)ctx; snprintf(txt_user, sizeof txt_user, "%s", user); snprintf(txt_name, sizeof txt_name, "%s", pushname); txt_ts = ts; txt_dev = device; txt_lid = lid;
    if (txt_n < 2) snprintf(txt_utf8[txt_n], sizeof txt_utf8[0], "%.*s", (int)len, utf8);
    txt_n++;
}
static void gui_on_sent(void *ctx, const char *user, uint32_t device, int lid, const char *text, const char *msg_id, int ok)
{
    (void)ctx; (void)device; (void)lid; CHECK(strcmp(user, "4917612345678") == 0);
    if (snt_n < 2) { snprintf(snt_id[snt_n], sizeof snt_id[0], "%s", msg_id); snprintf(snt_text[snt_n], sizeof snt_text[0], "%s", text); }
    snt_n++; snt_ok += ok;
}
static void gui_on_ack(void *ctx, const char *msg_id, int status) { (void)ctx; if (ack_n < 8) { snprintf(gack_id[ack_n], sizeof gack_id[0], "%s", msg_id); ack_st[ack_n] = status; } ack_n++; }
/* one line composed in the GUI for the phone's number, once */
static int gui_chat_input_to(void *ctx, char *user, uint32_t ucap, uint32_t *device, int *lid, char *line, uint32_t cap)
{
    (void)ctx; if (cit_calls++) return 0;
    snprintf(user, ucap, "4917612345678"); *device = 0; *lid = 0; snprintf(line, cap, "Zeile aus der GUI \xc3\xa4"); return 1;
}
/* Bob's (the phone's) prekey bundle as the server lists it: registration BE32, type 05, identity, skey{id BE24, value,
 * signature}, key{id, value} */
static void enqueue_bundle(const wab_value *iq_id)
{
    static wab_node list, usr, parts[5], sk[3], ok[2]; static wab_attr ua[1];
    static uint8_t ident[32], spk[32], sig[64], opk[32]; static const uint8_t reg[4] = { 0, 0, 0xBE, 0xEF }, ty[1] = { 5 }, skid[3] = { 0, 0, 7 }, okid[3] = { 0, 0, 42 };
    CHECK(vec("bob_ident_pub", ident, 32) == 32 && vec("bob_spk_pub", spk, 32) == 32 && vec("bob_spk_sig", sig, 64) == 64 && vec("bob_opk_pub", opk, 32) == 32);
    wab_node_init(&parts[0], "registration"); parts[0].val = wab_bytes(reg, 4);
    wab_node_init(&parts[1], "type"); parts[1].val = wab_bytes(ty, 1);
    wab_node_init(&parts[2], "identity"); parts[2].val = wab_bytes(ident, 32);
    wab_node_init(&sk[0], "id"); sk[0].val = wab_bytes(skid, 3); wab_node_init(&sk[1], "value"); sk[1].val = wab_bytes(spk, 32); wab_node_init(&sk[2], "signature"); sk[2].val = wab_bytes(sig, 64);
    wab_node_init(&parts[3], "skey"); parts[3].val.kind = WAB_LIST; parts[3].children = sk; parts[3].n_children = 3;
    wab_node_init(&ok[0], "id"); ok[0].val = wab_bytes(okid, 3); wab_node_init(&ok[1], "value"); ok[1].val = wab_bytes(opk, 32);
    wab_node_init(&parts[4], "key"); parts[4].val.kind = WAB_LIST; parts[4].children = ok; parts[4].n_children = 2;
    wab_node_init(&usr, "user"); ua[0].key = wab_s("jid"); ua[0].val = wab_jid_value("4917612345678", "s.whatsapp.net", 0); usr.attrs = ua; usr.n_attrs = 1;
    usr.val.kind = WAB_LIST; usr.children = parts; usr.n_children = 5;
    wab_node_init(&list, "list"); list.val.kind = WAB_LIST; list.children = &usr; list.n_children = 1;
    enqueue_result(iq_id, &list);
}
/* <message from=phone id type=text t><enc v=2 type=pkmsg|msg>vector</enc></message> */
/* lid = 1: the phone sends from its LID address (live: the phone always does; our session with it is stored under its
 * number, so the core must find it through the credentials' number <-> LID pair) */
static void enqueue_phone_message(const char *vector, const char *id, const char *type, int lid)
{
    static wab_node m, enc; static wab_attr ma[5], ea[2]; static uint8_t body[2][1024]; static int slot; uint32_t l;
    uint8_t *b = body[slot & 1]; slot++;
    l = vec(vector, b, 1024); CHECK(l > 50);
    wab_node_init(&enc, "enc"); ea[0].key = wab_s("v"); ea[0].val = wab_text("2"); ea[1].key = wab_s("type"); ea[1].val = wab_text(type); enc.attrs = ea; enc.n_attrs = 2; enc.val = wab_bytes(b, l);
    wab_node_init(&m, "message");
    ma[0].key = wab_s("from"); ma[0].val = lid ? wab_jid_value("123456789012345", "lid", 0) : wab_jid_value("4917612345678", "s.whatsapp.net", 0);
    ma[1].key = wab_s("id"); ma[1].val = wab_text(id); ma[2].key = wab_s("type"); ma[2].val = wab_text("text"); ma[3].key = wab_s("t"); ma[3].val = wab_text("1764300010");
    ma[4].key = wab_s("notify"); ma[4].val = wab_text("Telefon");                 /* the sender's pushname, as the server adds it */
    m.attrs = ma; m.n_attrs = 5; m.val.kind = WAB_LIST; m.children = &enc; m.n_children = 1;
    enqueue_node(&m);
}

/* <iq from=s.whatsapp.net type=result id=ID>[child]</iq> */
static void enqueue_result(const wab_value *id, const wab_node *child)
{
    wab_node n; wab_attr a[3];
    wab_node_init(&n, "iq");
    a[0].key = wab_s("from"); a[0].val = wab_jid_value("", "s.whatsapp.net", 0);
    a[1].key = wab_s("type"); a[1].val = wab_text("result");
    a[2].key = wab_s("id"); a[2].val = *id;
    n.attrs = a; n.n_attrs = 3;
    if (child) { n.val.kind = WAB_LIST; n.children = child; n.n_children = 1; }
    enqueue_node(&n);
}
/* a compressed frame: flags 02, then a zlib stream with one stored block (inflate's Huffman paths are covered by
 * make inflate-test; this exercises the frame path in the core) */
static void enqueue_compressed_node(const wab_node *n)
{
    uint8_t b[1024], f[1100]; uint32_t l, o = 0, ad;
    if (wab_encode_node(n, b, sizeof b, &l) != WAB_OK) { CHECK(!"encode"); return; }
    f[o++] = 0x02; f[o++] = 0x78; f[o++] = 0x01;                /* flags; CMF, FLG */
    f[o++] = 0x01; f[o++] = (uint8_t)l; f[o++] = (uint8_t)(l >> 8); f[o++] = (uint8_t)~l; f[o++] = (uint8_t)(~l >> 8);
    memcpy(f + o, b, l); o += l;
    ad = wa_adler32(b, l); f[o++] = (uint8_t)(ad >> 24); f[o++] = (uint8_t)(ad >> 16); f[o++] = (uint8_t)(ad >> 8); f[o++] = (uint8_t)ad;
    enqueue(f, o);
}
static void enqueue_stream_error(const char *code)
{
    wab_node n; wab_attr a[1];
    wab_node_init(&n, "stream:error"); a[0].key = wab_s("code"); a[0].val = wab_text(code); n.attrs = a; n.n_attrs = 1;
    enqueue_node(&n);
}

/* a WebSocket server frame (unmasked binary) with the 3-byte WA length and the "ciphertext" */
static int32_t io_recv(void *ctx, uint8_t *p, uint32_t cap, uint32_t timeout_ms)
{
    (void)ctx;
    if (closed_by_server) return -1;
    if (qhead == qtail && closed_after_queue) { closed_by_server = 1; return -1; }
    if (big_off >= big_len) {
        if (qhead == qtail) { usleep(timeout_ms * 1000 > 200000 ? 200000 : timeout_ms * 1000); return 0; }
        /* build the next WebSocket message (one or several WA frames, optionally led by an oversize one) into big */
        uint32_t o = 0, total = 0, k, n;
        if (fat_batch && qhead == fat_first) { fat_batch = 0; fat_frame = fat_real ? fat_len + 16 : fat_size; coalesce = 1; coalesce_n = 6; rx_before_batch = rx_total; }   /* F/G: the fat message */
        n = coalesce && qtail - qhead >= (uint32_t)coalesce_n ? (uint32_t)coalesce_n : 1;
        for (k = 0; k < n; k++) total += 3 + qlen[(qhead + k) & 15] + 16;
        if (fat_frame) total += 3 + fat_frame;
        if (coalesce) coalesce = 0;
        big[o++] = 0x82;
        if (total < 126) big[o++] = (uint8_t)total; else if (total < 65536) { big[o++] = 126; big[o++] = (uint8_t)(total >> 8); big[o++] = (uint8_t)total; }
        else { big[o++] = 127; memset(big + o, 0, 4); o += 4; big[o++] = (uint8_t)(total >> 24); big[o++] = (uint8_t)(total >> 16); big[o++] = (uint8_t)(total >> 8); big[o++] = (uint8_t)total; }
        if (fat_frame) {
            big[o++] = (uint8_t)(fat_frame >> 16); big[o++] = (uint8_t)(fat_frame >> 8); big[o++] = (uint8_t)fat_frame;
            if (fat_real) { memcpy(big + o, fatbuf, fat_len); memset(big + o + fat_len, 0xee, 16); } else memset(big + o, 0xfa, fat_frame);
            o += fat_frame; fat_frame = 0;
        }
        for (k = 0; k < n; k++) {
            uint32_t len = qlen[qhead & 15], flen = len + 16; const uint8_t *f = queue[qhead & 15];
            qhead++;
            big[o++] = (uint8_t)(flen >> 16); big[o++] = (uint8_t)(flen >> 8); big[o++] = (uint8_t)flen;
            memcpy(big + o, f, len); o += len; memset(big + o, 0xee, 16); o += 16;
        }
        big_len = o; big_off = 0;
        if (fat_frame == 0 && coalesce_n == 6) coalesce_n = 2;
    }
    {   /* served in chunks no larger than the caller's buffer (the TCP stack hands over what has arrived) */
        uint32_t c = big_len - big_off; if (c > cap) c = cap;
        if (slow_chunk) { if (c > slow_chunk) c = slow_chunk; usleep(slow_ms * 1000); }
        memcpy(p, big + big_off, c); big_off += c; rx_total += c;
        return (int32_t)c;
    }
}

/* the client's masked frames: pongs (opcode 10), close (8), binary nodes (2) */
static int io_send(void *ctx, const uint8_t *p, uint32_t n)
{
    (void)ctx;
    while (n >= 2) {
        uint32_t op = p[0] & 15, len = p[1] & 127, o = 2, i; const uint8_t *mask; static uint8_t pl[4096];
        if (len == 126) { len = ((uint32_t)p[2] << 8) | p[3]; o = 4; }
        mask = p + o; o += 4;
        if (o + len > n || len > sizeof pl) return 0;
        for (i = 0; i < len; i++) pl[i] = p[o + i] ^ mask[i & 3];
        if (op == 10) pongs++;
        else if (op == 8) { closes++; }
        else if (op == 2) {
            const wab_node *nd; wab_arena a; int e; uint32_t flen = ((uint32_t)pl[0] << 16) | ((uint32_t)pl[1] << 8) | pl[2];
            CHECK(flen == len - 3 && flen >= 16);
            wab_arena_init(&a, arena_mem, sizeof arena_mem);
            e = wab_decode_frame(pl + 3, flen - 16, &a, &nd);
            CHECK(e == WAB_OK);
            if (e == WAB_OK) {
                const wab_value *type = wab_get_attr(nd, "type"), *id = wab_get_attr(nd, "id"), *xmlns = wab_get_attr(nd, "xmlns");
                CHECK(wab_str_eq(&nd->tag, "iq") || wab_str_eq(&nd->tag, "ack") || wab_str_eq(&nd->tag, "message") || wab_str_eq(&nd->tag, "receipt"));
                if (wab_str_eq(&nd->tag, "message")) {
                    /* our text to the phone: <message id type=text to><participants><to jid><enc v=2 type/></to></participants>[<device-identity/>]</message> */
                    const wab_value *to = wab_get_attr(nd, "to"); const wab_node *parts = wab_get_child(nd, "participants"), *pto = parts ? wab_get_child(parts, "to") : 0, *enc = pto ? wab_get_child(pto, "enc") : 0, *di = wab_get_child(nd, "device-identity");
                    const wab_value *v = enc ? wab_get_attr(enc, "v") : 0, *et = enc ? wab_get_attr(enc, "type") : 0, *pj = pto ? wab_get_attr(pto, "jid") : 0;
                    wab_node ack; wab_attr aa[3];
                    msgs++;
                    CHECK(id && id->kind == WAB_STR && id->str.len == 22 && strncmp((const char *)id->str.p, "3EB0", 4) == 0);
                    CHECK(type && wab_str_eq(&type->str, "text"));
                    CHECK(to && to->kind == WAB_JID && wab_str_eq(&to->jid.user, "4917612345678") && wab_str_eq(&to->jid.server, "s.whatsapp.net") && to->jid.device == 0);
                    CHECK(pj && pj->kind == WAB_JID && wab_str_eq(&pj->jid.user, "4917612345678") && pj->jid.device == 0);
                    CHECK(v && wab_str_eq(&v->str, "2"));
                    CHECK(et && (wab_str_eq(&et->str, "pkmsg") || wab_str_eq(&et->str, "msg")));
                    enc_is_pk = et && wab_str_eq(&et->str, "pkmsg");
                    CHECK(enc_is_pk ? di && di->val.kind == WAB_BYTES && di->val.str.len > 100 : di == 0);   /* the device identity rides along with a prekey message */
                    if (enc && enc->val.kind == WAB_BYTES && enc->val.str.len <= sizeof enc_out) { memcpy(enc_out, enc->val.str.p, enc->val.str.len); enc_out_len = enc->val.str.len; }
                    if (id && id->kind == WAB_STR) snprintf(msg_id, sizeof msg_id, "%.*s", (int)id->str.len, (const char *)id->str.p);
                    /* the server's ack, then (first message only) the phone's two answers: a prekey message starting a new session, a plain one */
                    wab_node_init(&ack, "ack"); aa[0].key = wab_s("class"); aa[0].val = wab_text("message"); aa[1].key = wab_s("id"); aa[1].val = *id; aa[2].key = wab_s("from"); aa[2].val = *to;
                    ack.attrs = aa; ack.n_attrs = 3; enqueue_node(&ack);
                    if (gui_sim) {                                           /* the phone read it: <receipt from id type=read t> */
                        static wab_node rc; static wab_attr rca[4];
                        wab_node_init(&rc, "receipt"); rca[0].key = wab_s("from"); rca[0].val = *to; rca[1].key = wab_s("id"); rca[1].val = *id;
                        rca[2].key = wab_s("type"); rca[2].val = wab_text("read"); rca[3].key = wab_s("t"); rca[3].val = wab_text("1764300020");
                        rc.attrs = rca; rc.n_attrs = 4; enqueue_node(&rc);
                    }
                    /* both answers are prekey messages: libsignal keeps sending those until it has seen a message of ours on the new session */
                    if (!phone_sent) { phone_sent = 1; enqueue_phone_message("wa_pkmsg1", "PHONE0000000001", "pkmsg", 0); enqueue_phone_message("wa_msg2", "PHONE0000000002", "pkmsg", 1); /* the second from the LID: same device, same session */
                        }
                }
                else if (wab_str_eq(&nd->tag, "receipt")) {
                    const wab_value *to = wab_get_attr(nd, "to"); int k = receipts < 2 ? receipts : 1;
                    receipts++;
                    if (fat_hist) {   /* H: the message receipt to the LID the bootstrap came from, then the hist_sync receipt to our own number */
                        CHECK(to && to->kind == WAB_JID && to->jid.device == 0 && (receipts == 1 ? wab_str_eq(&to->jid.user, "123456789012345") && wab_str_eq(&to->jid.server, "lid")
                                                                                 : wab_str_eq(&to->jid.user, "4917612345678") && wab_str_eq(&to->jid.server, "s.whatsapp.net")));
                    } else
                    CHECK(to && to->kind == WAB_JID && to->jid.device == 0 && (receipts == 1 ? wab_str_eq(&to->jid.user, "4917612345678") && wab_str_eq(&to->jid.server, "s.whatsapp.net")
                                                                             : wab_str_eq(&to->jid.user, "123456789012345") && wab_str_eq(&to->jid.server, "lid")));   /* the receipt goes to the address the message came from */
                    CHECK(wab_get_attr(nd, "participant") == 0 && wab_get_attr(nd, "recipient") == 0);
                    if (type && type->kind == WAB_STR) snprintf(rcpt_type[k], sizeof rcpt_type[k], "%.*s", (int)type->str.len, (const char *)type->str.p);
                    if (id && id->kind == WAB_STR) snprintf(rcpt_id[k], sizeof rcpt_id[k], "%.*s", (int)id->str.len, (const char *)id->str.p);
                }
                else if (wab_str_eq(&nd->tag, "ack")) {
                    const wab_value *cl = wab_get_attr(nd, "class"), *to = wab_get_attr(nd, "to"); int k = stanza_acks < 2 ? stanza_acks : 1;
                    stanza_acks++;
                    if (cl && cl->kind == WAB_STR) snprintf(ack_class[k], sizeof ack_class[k], "%.*s", (int)cl->str.len, (const char *)cl->str.p);
                    if (id && id->kind == WAB_STR) snprintf(ack_id[k], sizeof ack_id[k], "%.*s", (int)id->str.len, (const char *)id->str.p);
                    if (id && id->kind == WAB_STR && id->str.len == 10 && memcmp(id->str.p, "FATBIG0001", 10) == 0) fat_acked++;
                    if (to && to->kind == WAB_JID) snprintf(ack_to[k], sizeof ack_to[k], "%.*s@%.*s", (int)to->jid.user.len, (const char *)to->jid.user.p, (int)to->jid.server.len, (const char *)to->jid.server.p);
                    CHECK((wab_get_attr(nd, "type") != 0) == (strcmp(ack_class[k], "message") != 0));   /* receipt / notification type copied, none for a message (whatsmeow) */
                    if (cl && cl->kind == WAB_STR && wab_str_eq(&cl->str, "status")) {
                        const wab_value *pa = wab_get_attr(nd, "participant"), *ty = wab_get_attr(nd, "type");
                        status_acks++;
                        CHECK(to && to->kind == WAB_JID && wab_str_eq(&to->jid.user, "status") && wab_str_eq(&to->jid.server, "broadcast"));
                        CHECK(pa && pa->kind == WAB_JID && wab_str_eq(&pa->jid.server, "lid") && ty && ty->kind == WAB_STR && wab_str_eq(&ty->str, "media"));
                        CHECK(id && id->kind == WAB_STR && wab_str_eq(&id->str, "ACA242C50E842BEE"));
                    }
                }
                else if (xmlns && wab_str_eq(&xmlns->str, "w:p")) { keepalives++; CHECK(type && wab_str_eq(&type->str, "get")); CHECK(wab_get_child(nd, "ping") != 0); }
                else if (xmlns && wab_str_eq(&xmlns->str, "encrypt") && wab_get_child(nd, "count")) {
                    wab_node c; wab_attr ca[1];
                    counts++; CHECK(type && wab_str_eq(&type->str, "get"));
                    wab_node_init(&c, "count"); ca[0].key = wab_s("value"); ca[0].val = wab_text(counts == 1 ? "0" : "3"); c.attrs = ca; c.n_attrs = 1;
                    enqueue_result(id, &c);
                }
                else if (xmlns && wab_str_eq(&xmlns->str, "encrypt") && wab_get_child(nd, "key")) {
                    const wab_node *u = wab_get_child(wab_get_child(nd, "key"), "user"); const wab_value *uj = u ? wab_get_attr(u, "jid") : 0, *rs = u ? wab_get_attr(u, "reason") : 0;
                    bundles++; CHECK(type && wab_str_eq(&type->str, "get"));
                    CHECK(uj && uj->kind == WAB_JID && wab_str_eq(&uj->jid.user, "4917612345678") && wab_str_eq(&uj->jid.server, "s.whatsapp.net") && uj->jid.device == 0);
                    CHECK(rs && wab_str_eq(&rs->str, "identity"));
                    enqueue_bundle(id);
                }
                else if (xmlns && wab_str_eq(&xmlns->str, "encrypt") && wab_get_child(nd, "list")) {
                    const wab_node *reg = wab_get_child(nd, "registration"), *ty = wab_get_child(nd, "type"), *idn = wab_get_child(nd, "identity"), *list = wab_get_child(nd, "list"), *skey = wab_get_child(nd, "skey");
                    uint32_t k;
                    uploads++; CHECK(type && wab_str_eq(&type->str, "set"));
                    CHECK(reg && reg->val.kind == WAB_BYTES && reg->val.str.len == 4 && reg->val.str.p[2] == 0x12 && reg->val.str.p[3] == 0x34);
                    CHECK(ty && ty->val.kind == WAB_BYTES && ty->val.str.len == 1 && ty->val.str.p[0] == 5);
                    CHECK(idn && idn->val.kind == WAB_BYTES && idn->val.str.len == 32);
                    CHECK(list && list->val.kind == WAB_LIST && list->n_children == 3);
                    for (k = 0; list && k < list->n_children; k++) {
                        const wab_node *key = &list->children[k], *kid = wab_get_child(key, "id"), *kv = wab_get_child(key, "value");
                        upload_keys++;
                        if (!(wab_str_eq(&key->tag, "key") && kid && kid->val.str.len == 3 && kid->val.str.p[2] == (uint8_t)(k + 1) && kv && kv->val.str.len == 32
                              && memcmp(kv->val.str.p, prekeys.k[k].pub, 32) == 0)) bad_upload++;
                    }
                    CHECK(skey && wab_get_child(skey, "id") && wab_get_child(skey, "value") && wab_get_child(skey, "signature") && wab_get_child(skey, "signature")->val.str.len == 64);
                    enqueue_result(id, 0);
                }
                else if (xmlns && wab_str_eq(&xmlns->str, "passive")) {
                    wab_node ntf, rcpt, cnt, sts, senc; wab_attr na[4], ra[4], ca[1], sa[5], sea[1];
                    actives++; CHECK(type && wab_str_eq(&type->str, "set")); CHECK(wab_get_child(nd, "active") != 0);
                    enqueue_result(id, 0);
                    /* what the server then sends: a compressed notification and a receipt (both to be acknowledged) */
                    wab_node_init(&ntf, "notification"); na[0].key = wab_s("from"); na[0].val = wab_jid_value("", "s.whatsapp.net", 0);
                    na[1].key = wab_s("id"); na[1].val = wab_text("1234567890"); na[2].key = wab_s("type"); na[2].val = wab_text("encrypt"); na[3].key = wab_s("t"); na[3].val = wab_text("1764300001");
                    ntf.attrs = na; ntf.n_attrs = 4; wab_node_init(&cnt, "count"); ca[0].key = wab_s("value"); ca[0].val = wab_text("7"); cnt.attrs = ca; cnt.n_attrs = 1;   /* 7 >= WA_PREKEYS_MIN_SERVER: no upload (the chat scenario tests the low count) */
                    ntf.val.kind = WAB_LIST; ntf.children = &cnt; ntf.n_children = 1;
                    enqueue_compressed_node(&ntf);
                    /* a status broadcast as in live runs 11/12 (acknowledged with class=status type=media participant, not decrypted) */
                    wab_node_init(&sts, "status"); sa[0].key = wab_s("from"); sa[0].val = wab_jid_value("status", "broadcast", 0);
                    sa[1].key = wab_s("type"); sa[1].val = wab_text("media"); sa[2].key = wab_s("id"); sa[2].val = wab_text("ACA242C50E842BEE");
                    sa[3].key = wab_s("participant"); sa[3].val = wab_jid_value("123456789012345", "lid", 0); sa[4].key = wab_s("offline"); sa[4].val = wab_text("3");
                    sts.attrs = sa; sts.n_attrs = 5; wab_node_init(&senc, "enc"); sea[0].key = wab_s("type"); sea[0].val = wab_text("msg"); senc.attrs = sea; senc.n_attrs = 1;
                    senc.val.kind = WAB_BYTES; senc.val.str.p = (const uint8_t *)"\x33garbage"; senc.val.str.len = 8; sts.val.kind = WAB_LIST; sts.children = &senc; sts.n_children = 1;
                    enqueue_node(&sts);
                    wab_node_init(&rcpt, "receipt"); ra[0].key = wab_s("from"); ra[0].val = wab_jid_value("4917612345678", "s.whatsapp.net", 0);
                    ra[1].key = wab_s("id"); ra[1].val = wab_text("ABCDEF1234"); ra[2].key = wab_s("type"); ra[2].val = wab_text("read"); ra[3].key = wab_s("t"); ra[3].val = wab_text("1764300002");
                    rcpt.attrs = ra; rcpt.n_attrs = 4;
                    enqueue_node(&rcpt);
                    if (enc_notice) {
                        static wab_node en, ec; static wab_attr ena[4], eca[1];
                        wab_node_init(&en, "notification"); ena[0].key = wab_s("from"); ena[0].val = wab_jid_value("", "s.whatsapp.net", 0);
                        ena[1].key = wab_s("id"); ena[1].val = wab_text("ENC000000001"); ena[2].key = wab_s("type"); ena[2].val = wab_text("encrypt"); ena[3].key = wab_s("t"); ena[3].val = wab_text("1764300002");
                        en.attrs = ena; en.n_attrs = 4; wab_node_init(&ec, "count"); eca[0].key = wab_s("value"); eca[0].val = wab_text("2"); ec.attrs = eca; ec.n_attrs = 1;
                        en.val.kind = WAB_LIST; en.children = &ec; en.n_children = 1;
                        enqueue_node(&en);
                    }
                    if (fat_batch) {
                        /* F/G: the offline batch as one WebSocket message far longer than a TLS record: a fat frame
                           (F: a real 40 KB notification, decoded and acknowledged; G: 200 KB of garbage, longer than
                           the core's buffer, skipped) followed by six 3 KB notifications (acknowledged), then the marker */
                        static uint8_t blob[3000], bigblob[40000]; static wab_node fn[6], fc[6], fatn, fatc; static wab_attr fa[6][4], fta[4]; static char ids[6][12]; static wab_node ib, off; static wab_attr ia[1], oa[1]; int k;
                        memset(blob, 0x5b, sizeof blob); memset(bigblob, 0x5c, sizeof bigblob);
                        if (fat_real && fat_hist) {
                            /* H: <message from=<LID>:0 id type=text t notify><enc v=2 type=pkmsg>hist_pkmsg</enc></message>, the phone's bootstrap */
                            static uint8_t *hb; static uint32_t hl; static wab_node hm, he; static wab_attr ha[5], hea[2];
                            if (!hb) { hb = malloc(200000); hl = vec("hist_pkmsg", hb, 200000); }
                            CHECK(hl > 100000);
                            wab_node_init(&he, "enc"); hea[0].key = wab_s("v"); hea[0].val = wab_text("2"); hea[1].key = wab_s("type"); hea[1].val = wab_text("pkmsg"); he.attrs = hea; he.n_attrs = 2; he.val = wab_bytes(hb, hl);
                            wab_node_init(&hm, "message");
                            ha[0].key = wab_s("from"); ha[0].val = wab_jid_value("123456789012345", "lid", 0); ha[1].key = wab_s("id"); ha[1].val = wab_text("HIST00000000001");
                            ha[2].key = wab_s("type"); ha[2].val = wab_text("text"); ha[3].key = wab_s("t"); ha[3].val = wab_text("1764300004"); ha[4].key = wab_s("offline"); ha[4].val = wab_text("1");
                            hm.attrs = ha; hm.n_attrs = 5; hm.val.kind = WAB_LIST; hm.children = &he; hm.n_children = 1;
                            CHECK(wab_encode_frame(&hm, fatbuf, sizeof fatbuf, &fat_len) == WAB_OK && fat_len > hl);
                        } else if (fat_real) {
                            wab_node_init(&fatn, "notification"); fta[0].key = wab_s("from"); fta[0].val = wab_jid_value("", "s.whatsapp.net", 0);
                            fta[1].key = wab_s("id"); fta[1].val = wab_text("FATBIG0001"); fta[2].key = wab_s("type"); fta[2].val = wab_text("server_sync"); fta[3].key = wab_s("t"); fta[3].val = wab_text("1764300003");
                            fatn.attrs = fta; fatn.n_attrs = 4;
                            wab_node_init(&fatc, "collection"); fatc.val = wab_bytes(bigblob, sizeof bigblob);
                            fatn.val.kind = WAB_LIST; fatn.children = &fatc; fatn.n_children = 1;
                            CHECK(wab_encode_frame(&fatn, fatbuf, sizeof fatbuf, &fat_len) == WAB_OK && fat_len > 40000);
                        }
                        for (k = 0; k < 6; k++) {
                            snprintf(ids[k], sizeof ids[k], "FAT%07d", k);
                            wab_node_init(&fn[k], "notification"); fa[k][0].key = wab_s("from"); fa[k][0].val = wab_jid_value("", "s.whatsapp.net", 0);
                            fa[k][1].key = wab_s("id"); fa[k][1].val = wab_text(ids[k]); fa[k][2].key = wab_s("type"); fa[k][2].val = wab_text("status"); fa[k][3].key = wab_s("t"); fa[k][3].val = wab_text("1764300003");
                            fn[k].attrs = fa[k]; fn[k].n_attrs = 4;
                            wab_node_init(&fc[k], "blob"); fc[k].val = wab_bytes(blob, sizeof blob);
                            fn[k].val.kind = WAB_LIST; fn[k].children = &fc[k]; fn[k].n_children = 1;
                        }
                        /* the frames already queued go out one by one; the message starting with the first fat
                           notification carries the oversize frame in front and all six notifications */
                        fat_first = qtail;
                        for (k = 0; k < 6; k++) enqueue_node(&fn[k]);
                        wab_node_init(&off, "offline"); oa[0].key = wab_s("count"); oa[0].val = wab_text("7"); off.attrs = oa; off.n_attrs = 1;
                        wab_node_init(&ib, "ib"); ia[0].key = wab_s("from"); ia[0].val = wab_jid_value("", "s.whatsapp.net", 0); ib.attrs = ia; ib.n_attrs = 1; ib.val.kind = WAB_LIST; ib.children = &off; ib.n_children = 1;
                        enqueue_node(&ib);
                    }
                }
                else if (wab_get_child(nd, "pair-device-sign")) {
                    const wab_node *di = wab_get_child(wab_get_child(nd, "pair-device-sign"), "device-identity"); const wab_value *ki;
                    signs++;
                    CHECK(type && wab_str_eq(&type->str, "result"));
                    CHECK(id && wab_str_eq(&id->str, "3EB0ABCDEF"));
                    CHECK(di && di->val.kind == WAB_BYTES && di->val.str.len > 100);
                    ki = di ? wab_get_attr(di, "key-index") : 0; CHECK(ki && wab_str_eq(&ki->str, "3"));
                    memcpy(sign_frame, pl + 3, flen - 16); sign_len = flen - 16;
                    if (stage == 3) { wab_node end; stage = 4; enqueue_stream_error("515"); wab_node_init(&end, "xmlstreamend"); enqueue_node(&end); coalesce = 1; closed_after_queue = 1; }
                }
                else if (type && wab_str_eq(&type->str, "error")) {
                    const wab_node *er = wab_get_child(nd, "error"); const wab_value *c, *t;
                    errors++;
                    c = er ? wab_get_attr(er, "code") : 0; t = er ? wab_get_attr(er, "text") : 0;
                    if (c) snprintf(err_code, sizeof err_code, "%.*s", (int)c->str.len, (const char *)c->str.p);
                    if (t) snprintf(err_text, sizeof err_text, "%.*s", (int)t->str.len, (const char *)t->str.p);
                }
                else if (type && wab_str_eq(&type->str, "result") && nd->val.kind == WAB_NONE) {
                    /* the pair-device ack: id of the recorded IQ */
                    acks++;
                    CHECK(id && id->str.len > 0);
                    if (stage == 1) stage = 2;
                }
                else CHECK(!"unexpected client node");
            }
        }
        p += o + len; n -= o + len;
    }
    return 1;
}
static void show_qr(void *ctx, const char *text, const qr *code, uint32_t valid_ms, uint32_t index, uint32_t count)
{
    (void)ctx; codes_shown++;
    CHECK(strncmp(text, "https://wa.me/settings/linked_devices#2@", 40) == 0);
    CHECK(code->size == 61 && code->version == 11);     /* 277 chars, level L */
    CHECK(count == 6 && index == (uint32_t)codes_shown);
    CHECK(valid_ms == (index == 1 ? exp_first_ms : exp_next_ms));
    if (index == scan_at_code) { enqueue(ps_frame, ps_len); stage = 3; }   /* the phone scans this code "immediately" */
}
static void qr_tick(void *ctx, uint32_t remaining_ms) { (void)ctx; (void)remaining_ms; ticks++; }
static void qr_hide(void *ctx, const char *status) { (void)ctx; printf("           [display] %s\n", status); }
static int saved; static void save_creds(void *ctx) { (void)ctx; saved++; }

static void reset(wa_probe_io *io, wa_creds *creds)
{
    qhead = qtail = 0; closed_by_server = 0; closed_after_queue = 0; coalesce = 0; coalesce_n = 2; fat_frame = 0; fat_batch = 0; fat_first = 0xffffffffu; fat_size = 0; fat_real = 0; fat_hist = 0; fat_len = 0; fat_acked = 0; big_len = big_off = 0; rx_total = 0; rx_before_batch = 0; slow_chunk = slow_ms = 0; io->drain_quiet_ms = 0; stage = 1; codes_shown = ticks = pongs = keepalives = acks = signs = errors = closes = 0; sign_len = 0; saved = 0;
    err_code[0] = err_text[0] = 0;
    memset(creds, 0, sizeof *creds); test_identity(&creds->id);
    io->creds = creds; io->creds_loaded = 1; io->paired_now = 0;
    enc_notice = 0; counts = uploads = actives = stanza_acks = status_acks = upload_keys = bad_upload = prekeys_saved = 0; memset(ack_class, 0, sizeof ack_class); memset(ack_id, 0, sizeof ack_id); memset(ack_to, 0, sizeof ack_to);
    wa_prekeys_init(&prekeys); io->prekeys = &prekeys; io->prekeys_loaded = 1; io->prekeys_wanted = 3; io->save_prekeys = save_prekeys; io->linger_ms = 1500;
}

int main(int argc, char **argv)
{
    message_text_tests();
    static wa_probe_io io; static wa_creds creds; static uint8_t seed[64]; FILE *f; int r;
    if (argc < 3 || argc > 5) { printf("usage: wa_pair_sim <pair_device_iq.bin> <pair_success_iq.bin> [signal_vectors.txt [histsync_vectors.txt]]\n"); return 2; }
    if (argc >= 4) {   /* both vector files into one text */
        int a; vec_text = malloc(2 << 20); vec_len = 0;
        for (a = 3; a < argc; a++) { f = fopen(argv[a], "rb"); if (!f) { printf("cannot open %s\n", argv[a]); return 2; } vec_len += (uint32_t)fread(vec_text + vec_len, 1, (2u << 20) - 1 - vec_len, f); fclose(f); }
        vec_text[vec_len] = 0;
    }
    clock_gettime(CLOCK_MONOTONIC, &t0);
    f = fopen(argv[1], "rb"); pd_frame = malloc(4096); pd_len = (uint32_t)fread(pd_frame, 1, 4096, f); fclose(f);
    f = fopen(argv[2], "rb"); ps_frame = malloc(4096); ps_len = (uint32_t)fread(ps_frame, 1, 4096, f); fclose(f);
    memset(seed, 7, sizeof seed);
    io.send = io_send; io.recv = io_recv; io.reconnect = 0; io.now_ms = now_ms; io.log = log_line;
    io.host = "web.whatsapp.com"; io.seed = seed; io.seed_len = 64; io.mode = WA_MODE_PAIR; io.debug = 0;
    io.show_qr = show_qr; io.qr_tick = qr_tick; io.qr_hide = qr_hide; io.save_creds = save_creds; io.qr_mask = QR_MASK_AUTO;
    io.qr_first_ms = 3000; io.qr_next_ms = 1500;

    /* ---- A: the phone scans the second code; full path up to the reconnect ---- */
    printf("--- A: pair-device, two codes, scan, pair-success, pair-device-sign, 515 ---\n");
    reset(&io, &creds); scan_at_code = 2;
    r = wa_probe_sim_pair(&io, pd_frame, pd_len);
    printf("%s\n", io.result);
    CHECK(r == 0 && strstr(io.result, "no reconnect callback") != 0);   /* the sim stops where the login connection would start */
    CHECK(acks == 1 && codes_shown == 2 && signs == 1 && errors == 0 && closes == 1);
    CHECK(ticks >= 2 && pongs == 0);                                      /* first code 3 s: no 4-s pong due yet */
    CHECK(io.paired_now && creds.paired && saved == 1);
    CHECK(strcmp(creds.jid_user, "4917612345678") == 0 && creds.jid_device == 7 && strcmp(creds.lid_user, "123456789012345") == 0);
    CHECK(strcmp(creds.platform, "android") == 0 && strcmp(creds.business, "Amiga Test") == 0);
    CHECK(creds.adv.key_index == 3 && creds.adv.signed_by_us && wa_pair_check_device_sig(&creds.adv, &creds.id));
    CHECK(io.t_515 && io.t_sign_sent && io.t_pair_success && io.t_qr_shown && io.d_verify && io.qr_shown == 2);   /* the 515 was the first of two frames in one message */
    { f = fopen("build/pair_sim_sign.bin", "wb"); if (f) { fwrite(sign_frame, 1, sign_len, f); fclose(f); } }

    /* ---- B: wrong ADV secret in the identity: error IQ 401 hmac-mismatch, close, no sign ---- */
    printf("--- B: pair-success under a foreign ADV secret ---\n");
    reset(&io, &creds); scan_at_code = 1; creds.id.adv_secret[5] ^= 1;
    r = wa_probe_sim_pair(&io, pd_frame, pd_len);
    printf("%s\n", io.result);
    CHECK(r == 0 && strstr(io.result, "REJECTED") != 0 && signs == 0 && errors == 1 && closes == 1 && !creds.paired && saved == 0);
    CHECK(strcmp(err_code, "401") == 0 && strcmp(err_text, "hmac-mismatch") == 0);

    /* ---- C: nobody scans: 6 codes, pongs and keepalives while waiting, close, no reconnect ---- */
    printf("--- C: codes exhausted (6 x short validity) ---\n");
    reset(&io, &creds); scan_at_code = 0; io.qr_first_ms = exp_first_ms = 4500; io.qr_next_ms = exp_next_ms = 1000;
    r = wa_probe_sim_pair(&io, pd_frame, pd_len);
    printf("%s\n", io.result);
    CHECK(r == 0 && strstr(io.result, "not scanned") != 0 && codes_shown == 6 && signs == 0 && closes == 1 && !creds.paired);
    CHECK(pongs >= 1);                                                    /* 4.5 s first code: one pong due */
    io.qr_first_ms = exp_first_ms = 3000; io.qr_next_ms = exp_next_ms = 1500;

    /* ---- D: the login connection's first frame ---- */
    printf("--- D: login: <success> / <failure> ---\n");
    {   wab_node n; wab_attr a[2]; uint8_t b[256]; uint32_t l;
        reset(&io, &creds); creds.paired = 1; strcpy(creds.jid_user, "4917612345678"); creds.jid_device = 7;
        wab_node_init(&n, "success"); a[0].key = wab_s("t"); a[0].val = wab_text("1764300000"); a[1].key = wab_s("lid"); a[1].val = wab_jid_value("123456789012345", "lid", 7);
        n.attrs = a; n.n_attrs = 2;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        { hmac_drbg prng; drbg_instantiate(&prng, seed, sizeof seed); wa_prekeys_generate(&prekeys, 3, &prng); }   /* the sim skips wa_probe_prepare */
        r = wa_probe_sim_login(&io, b, l);
        printf("%s\n", io.result);
        CHECK(r == 1 && io.logged_in);
        CHECK(counts == 1 && uploads == 1 && actives == 1 && upload_keys == 3 && bad_upload == 0);
        CHECK(io.server_prekeys == 0 && io.prekeys_uploaded == 3 && io.active_set);
        /* after the upload the idle phase regenerates the batch: 3 pending again, record saved twice (upload, refill) */
        CHECK(prekeys_saved == 2 && wa_prekeys_pending(&prekeys) == 3 && prekeys.n == 6 && io.nextkeys_ready == 0);
        CHECK(stanza_acks == 3 && io.acks_sent == 3 && status_acks == 1 && io.frames_after_login == 6);   /* 3 results + notification + status + receipt */
        CHECK(strcmp(ack_class[0], "notification") == 0 && strcmp(ack_id[0], "1234567890") == 0 && strcmp(ack_to[0], "@s.whatsapp.net") == 0);
        CHECK(strcmp(ack_class[1], "receipt") == 0 && strcmp(ack_id[1], "ABCDEF1234") == 0 && strcmp(ack_to[1], "4917612345678@s.whatsapp.net") == 0);
        CHECK(closes == 1);
        /* a second login: the server holds 3 (< 5) and nothing is pending -> a batch is generated online, then uploaded,
         * and the idle phase refills the pending batch */
        reset(&io, &creds); creds.paired = 1; strcpy(creds.jid_user, "4917612345678"); creds.jid_device = 7; counts = 1; /* so the fake answers "3" */
        wab_node_init(&n, "success"); a[0].key = wab_s("t"); a[0].val = wab_text("1764300000"); a[1].key = wab_s("lid"); a[1].val = wab_jid_value("123456789012345", "lid", 7); n.attrs = a; n.n_attrs = 2;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        r = wa_probe_sim_login(&io, b, l);
        CHECK(r == 1 && uploads == 1 && actives == 1 && io.server_prekeys == 3 && io.prekeys_uploaded == 3 && upload_keys == 3);
        CHECK(wa_prekeys_pending(&prekeys) == 3 && prekeys.n == 6 && prekeys_saved == 3);   /* saved: generated, uploaded, refilled */
        wab_node_init(&n, "failure"); a[0].key = wab_s("reason"); a[0].val = wab_text("401"); n.attrs = a; n.n_attrs = 1;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        r = wa_probe_sim_login(&io, b, l);
        printf("%s\n", io.result);
        CHECK(r == 0 && !io.logged_in && strstr(io.result, "REJECTED") != 0);
    }
    /* ---- E: the interim chat (docs/SIGNAL.md): our text to the phone (bundle, X3DH, pkmsg + device identity), the
     * phone's two answers (a prekey message that starts a session the other way round, then a plain message), receipts;
     * a second connection reuses the stored session (plain msg, no bundle) ---- */
    if (vec_text) {
        wab_node n; wab_attr a[2]; uint8_t b[256]; uint32_t l; int i;
        printf("--- E: chat: bundle, pkmsg out, two pkmsg in, receipts, session reuse ---\n");
        reset(&io, &creds); creds.paired = 1; strcpy(creds.jid_user, "4917612345678"); creds.jid_device = 7; strcpy(creds.lid_user, "123456789012345"); creds.lid_device = 7; enc_notice = 1;
        creds.adv.details_len = 120; memset(creds.adv.details, 0x5a, 120); memset(creds.adv.account_sig_key, 1, 32); memset(creds.adv.account_sig, 2, 64); memset(creds.adv.device_sig, 3, 64);
        { hmac_drbg prng; drbg_instantiate(&prng, seed, sizeof seed); wa_prekeys_generate(&prekeys, 3, &prng); }
        /* the one-time prekey the phone used (tools/signalvectors: Alice's OPK 5), already uploaded */
        { wa_prekey *k = &prekeys.k[prekeys.n++]; k->id = 5; for (i = 0; i < 32; i++) k->priv[i] = (uint8_t)(i * 37 + 23); k->priv[0] &= 248; k->priv[31] &= 127; k->priv[31] |= 64; x25519_base_comb(k->pub, k->priv); k->uploaded = 1; if (prekeys.next_id <= 5) prekeys.next_id = 6; }
        io.sessions = &sessions; io.sessions_loaded = 0; io.save_sessions = save_sessions; io.chat_recv = chat_recv; io.chat_input = 0;
        io.chat_user = "4917612345678"; io.chat_device = 0; io.chat_lid = 0; io.chat_send = "Hallo vom Amiga"; io.linger_ms = 3000;
        io.on_state = gui_on_state; io.on_time = gui_on_time; io.on_text = gui_on_text; io.on_sent = gui_on_sent; io.on_ack = gui_on_ack;   /* the chat interface listens */
        st_n = tm_n = txt_n = snt_n = snt_ok = ack_n = 0; tm_last = 0;
        bundles = msgs = receipts = sessions_saved = recv_n = 0; enc_out_len = 0; memset(rcpt_type, 0, sizeof rcpt_type); memset(rcpt_id, 0, sizeof rcpt_id); memset(recv_text, 0, sizeof recv_text);
        wab_node_init(&n, "success"); a[0].key = wab_s("t"); a[0].val = wab_text("1764300000"); a[1].key = wab_s("lid"); a[1].val = wab_jid_value("123456789012345", "lid", 7); n.attrs = a; n.n_attrs = 2;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        r = wa_probe_sim_login(&io, b, l);
        printf("%s\n", io.result);
        CHECK(r == 1 && io.logged_in && uploads == 2 && actives == 1);        /* the second upload: the server's <notification type=encrypt><count value=2/> during the chat, as idle work */
        CHECK(io.server_prekeys == 0 && io.server_prekeys_notice == 2 && !io.prekeys_low_notice && io.prekeys_uploaded == 3 + 3);
        CHECK(bundles == 1 && msgs == 1 && enc_is_pk && enc_out_len > 100 && msg_id[0] == '3');
        CHECK(io.msgs_sent == 1 && io.sessions_started == 1 && io.t_msg_ack > 0 && io.t_msg_sent > 0 && io.d_session > 0);
        CHECK(io.msgs_received == 2 && io.msgs_failed == 0 && receipts == 2 && io.receipts_sent == 2);
        CHECK(strcmp(rcpt_type[0], "sender") == 0 && strcmp(rcpt_id[0], "PHONE0000000001") == 0 && strcmp(rcpt_type[1], "sender") == 0 && strcmp(rcpt_id[1], "PHONE0000000002") == 0);
        CHECK(recv_n == 2 && strcmp(recv_text[0], "Antwort vom Telefon: hallo Amiga!") == 0 && strcmp(recv_text[1], "zweite Nachricht, gleiche Sitzung \xe4\xf6\xfc") == 0);   /* UTF-8 -> Latin-1 for the console */
        CHECK(wa_prekeys_find(&prekeys, 5) == 0 && prekeys.n == 9);          /* the one-time prekey is gone; 3 + 3 uploaded + 3 refilled remain */
        CHECK(sessions.n == 1 && sessions_saved >= 3 && stanza_acks == 4);   /* no ack for decrypted messages: receipts only (+ the status broadcast, the encrypt notification) */
        {   /* the LID message decrypted in the session under the number; no second entry, the LID is the entry's alt address */
            sig_session *num = sig_store_get(&sessions, "4917612345678", 0, 0, 0); const sig_entry *e = num ? sig_store_entry(&sessions, num) : 0;
            CHECK(num && sig_store_get(&sessions, "123456789012345", 0, 1, 0) == num && e && strcmp(e->alt, "123456789012345") == 0 && e->lid == 0);
        }
        /* what the chat interface saw: both texts as UTF-8 with the pushname and the stanza's time, our message with its id,
         * the server's ack as SENT, the connection's states, the server clock from <success t> and the stanzas */
        CHECK(txt_n == 2 && strcmp(txt_user, "4917612345678") == 0 && txt_dev == 0 && txt_lid == 0 && strcmp(txt_name, "Telefon") == 0 && txt_ts == 1764300010);
        CHECK(strcmp(txt_utf8[0], "Antwort vom Telefon: hallo Amiga!") == 0 && strcmp(txt_utf8[1], "zweite Nachricht, gleiche Sitzung \xc3\xa4\xc3\xb6\xc3\xbc") == 0);
        CHECK(snt_n == 1 && snt_ok == 1 && strcmp(snt_id[0], msg_id) == 0 && strcmp(snt_text[0], "Hallo vom Amiga") == 0);
        CHECK(ack_n == 2 && strcmp(gack_id[0], msg_id) == 0 && ack_st[0] == WA_MSG_SENT);                      /* our ack, then the batch's read receipt */
        CHECK(strcmp(gack_id[1], "ABCDEF1234") == 0 && ack_st[1] == WA_MSG_READ);                             /* (an id the interface does not know: ignored there) */
        CHECK(st_n == 3 && st_seq[0] == WA_CONN_LOGIN && st_seq[1] == WA_CONN_ONLINE && st_seq[2] == WA_CONN_CLOSED);   /* the sim skips the handshake */
        CHECK(tm_n >= 3 && tm_last == 1764300002);                                                           /* <success t>, the messages, the batch's stanzas */
        { f = fopen("build/msg_pkmsg.bin", "wb"); if (f) { fwrite(enc_out, 1, enc_out_len, f); fclose(f); } }
        /* the store survives a write/read round trip and the next connection sends a plain message on the phone's session */
        {   static uint8_t rec[SIG_STORE_MAX_SIZE]; uint32_t rl = sig_store_write(rec, sizeof rec, &sessions);
            CHECK(rl > 0 && sig_store_read(&sessions, rec, rl) && sessions.n == 1);
        }
        reset(&io, &creds); creds.paired = 1; strcpy(creds.jid_user, "4917612345678"); creds.jid_device = 7; counts = 1;
        io.sessions = &sessions; io.sessions_loaded = 1; io.save_sessions = save_sessions; io.chat_recv = chat_recv; io.chat_input = 0;
        io.chat_user = "4917612345678"; io.chat_device = 0; io.chat_lid = 0; io.chat_send = "zweiter Text, bestehende Sitzung"; io.linger_ms = 1500;
        bundles = msgs = receipts = recv_n = 0; enc_is_pk = -1;
        /* a line composed in the chat interface goes out through chat_input_to (destination included), the phone's read
         * receipt comes back as WA_MSG_READ */
        io.on_state = gui_on_state; io.on_time = gui_on_time; io.on_text = gui_on_text; io.on_sent = gui_on_sent; io.on_ack = gui_on_ack; io.chat_input_to = gui_chat_input_to;
        st_n = tm_n = txt_n = snt_n = snt_ok = ack_n = cit_calls = 0; gui_sim = 1;
        wab_node_init(&n, "success"); a[0].key = wab_s("t"); a[0].val = wab_text("1764300000"); a[1].key = wab_s("lid"); a[1].val = wab_jid_value("123456789012345", "lid", 7); n.attrs = a; n.n_attrs = 2;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        r = wa_probe_sim_login(&io, b, l);
        printf("%s\n", io.result);
        CHECK(r == 1 && bundles == 0 && msgs == 2 && enc_is_pk == 0 && io.msgs_sent == 2 && io.sessions_started == 0 && io.msgs_received == 0 && receipts == 0);
        CHECK(cit_calls >= 2 && snt_n == 2 && snt_ok == 2 && strcmp(snt_text[0], "zweiter Text, bestehende Sitzung") == 0 && strcmp(snt_text[1], "Zeile aus der GUI \xc3\xa4") == 0);
        CHECK(strcmp(snt_id[1], msg_id) == 0 && strcmp(snt_id[0], snt_id[1]) != 0);
        CHECK(ack_n == 5 && ack_st[0] == WA_MSG_SENT && ack_st[1] == WA_MSG_READ && strcmp(gack_id[1], snt_id[0]) == 0);   /* scripted text: ack + read receipt (before <active/>) */
        CHECK(ack_st[2] == WA_MSG_READ && strcmp(gack_id[2], "ABCDEF1234") == 0);                                            /* the batch's receipt */
        CHECK(ack_st[3] == WA_MSG_SENT && ack_st[4] == WA_MSG_READ && strcmp(gack_id[4], snt_id[1]) == 0);                   /* the GUI line, in the linger loop */
        CHECK(stanza_acks == 5 && tm_last == 1764300020);                    /* notification + status + 3 receipts acknowledged; the clock follows the last receipt */
        gui_sim = 0; io.chat_input_to = 0;
    }
    /* ---- F: the offline batch as one long WebSocket message: a 40 KB stanza (longer than a TLS record, far shorter
     * than the 176 KiB message buffer) is collected, decrypted in place, decoded and acknowledged, the six 3 KB stanzas
     * behind it are acknowledged one by one as they stream in, the <offline> marker ends the drain before the chat ---- */
    printf("--- F: 58 KB WebSocket message trickling in 1 KB pieces (9 s, quiet timer 2 s): 40 KB stanza + 6 stanzas decoded and acknowledged ---\n");
    {   wab_node n; wab_attr a[2]; uint8_t b[256]; uint32_t l;
        reset(&io, &creds); creds.paired = 1; strcpy(creds.jid_user, "4917612345678"); creds.jid_device = 7; counts = 1; fat_batch = 1; fat_real = 1;
        slow_chunk = 1024; slow_ms = 150; io.drain_quiet_ms = 2000;             /* ~57 pieces, 8.5 s: bytes arriving must count as activity (live attempts 4 and 5) */
        io.sessions = 0; io.chat_user = 0; io.chat_send = 0; io.chat_input = 0; io.linger_ms = 1500;
        wab_node_init(&n, "success"); a[0].key = wab_s("t"); a[0].val = wab_text("1764300000"); a[1].key = wab_s("lid"); a[1].val = wab_jid_value("123456789012345", "lid", 7); n.attrs = a; n.n_attrs = 2;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        r = wa_probe_sim_login(&io, b, l);
        printf("%s\n", io.result);
        CHECK(r == 1 && io.logged_in && actives == 1);
        CHECK(stanza_acks == 10 && io.acks_sent == 10);                        /* notification + status + receipt + the 40 KB notification + 6 fat notifications */
        CHECK(fat_acked == 1);
        CHECK(strcmp(ack_id[1], "FAT0000005") == 0 && strcmp(ack_class[1], "notification") == 0);
        CHECK(io.frames_after_login == 3 + 3 + 7 + 1);                         /* 3 results, 3 small, 7 fat, the <ib offline> marker */
        CHECK(fat_frame == 0 && fat_batch == 0 && big_off == big_len);
        CHECK(io.rx_bytes == rx_total && rx_total > rx_before_batch + 58000);          /* every served byte was counted */
    }
    /* ---- G: the same batch led by a 200 KB frame, longer than the message buffer: skipped byte by byte with the Noise
     * counter advanced, the six stanzas behind it still decode and are acknowledged ---- */
    printf("--- G: 218 KB WebSocket message: 200 KB frame skipped, 6 stanzas acknowledged ---\n");
    {   wab_node n; wab_attr a[2]; uint8_t b[256]; uint32_t l;
        reset(&io, &creds); creds.paired = 1; strcpy(creds.jid_user, "4917612345678"); creds.jid_device = 7; counts = 1; fat_batch = 1; fat_real = 0; fat_size = 200000;
        io.sessions = 0; io.chat_user = 0; io.chat_send = 0; io.chat_input = 0; io.linger_ms = 1500;
        wab_node_init(&n, "success"); a[0].key = wab_s("t"); a[0].val = wab_text("1764300000"); a[1].key = wab_s("lid"); a[1].val = wab_jid_value("123456789012345", "lid", 7); n.attrs = a; n.n_attrs = 2;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        r = wa_probe_sim_login(&io, b, l);
        printf("%s\n", io.result);
        CHECK(r == 1 && io.logged_in && actives == 1);
        CHECK(stanza_acks == 9 && io.acks_sent == 9);                          /* notification + status + receipt + 6 fat notifications */
        CHECK(fat_acked == 0);
        CHECK(strcmp(ack_id[1], "FAT0000005") == 0 && strcmp(ack_class[1], "notification") == 0);
        CHECK(io.frames_after_login == 3 + 3 + 6 + 1);                         /* 3 results, 3 small, 6 fat, the <ib offline> marker (the skipped frame is not counted) */
        CHECK(fat_frame == 0 && fat_batch == 0 && big_off == big_len);
    }
    /* ---- H: the history bootstrap (docs/SIGNAL.md 7): a freshly paired companion gets the phone's 144 KB pkmsg from its LID
     * in the offline batch (tools/signalvectors -mode hist: libsignal + whatsmeow protos); X3DH as responder on our prekey 5,
     * decrypted in place in the receive buffer, inflated through the window into the parser; on_history gets 32 chats, the
     * message receipt goes to the LID, the hist_sync receipt to our number, the six stanzas behind it are acknowledged ---- */
    if (vec_text && strstr(vec_text, "hist_pkmsg=")) {
        wab_node n; wab_attr a[2]; uint8_t b[256]; uint32_t l; int i; uint8_t jid0[64], name0[64], text0[200];
        printf("--- H: history bootstrap: 144 KB pkmsg decrypted in place, inflated, parsed, 32 chats, receipts ---\n");
        reset(&io, &creds); creds.paired = 1; strcpy(creds.jid_user, "4917612345678"); creds.jid_device = 7; strcpy(creds.lid_user, "123456789012345"); creds.lid_device = 7; counts = 1;
        fat_batch = 1; fat_real = 1; fat_hist = 1;
        wa_prekeys_init(&prekeys);
        { wa_prekey *k = &prekeys.k[prekeys.n++]; k->id = 5; for (i = 0; i < 32; i++) k->priv[i] = (uint8_t)(i * 37 + 23); k->priv[0] &= 248; k->priv[31] &= 127; k->priv[31] |= 64; x25519_base_comb(k->pub, k->priv); k->uploaded = 1; prekeys.next_id = 6; }
        { hmac_drbg prng; drbg_instantiate(&prng, seed, sizeof seed); wa_prekeys_generate(&prekeys, 3, &prng); }
        sig_store_init(&sessions);
        io.sessions = &sessions; io.sessions_loaded = 1; io.save_sessions = save_sessions; io.chat_recv = chat_recv; io.chat_input = 0; io.chat_user = 0; io.chat_send = 0; io.linger_ms = 1500;
        io.hist_alloc = sim_hist_alloc; io.hist_free = sim_hist_free; io.on_history = sim_on_history; io.on_progress = sim_on_progress;
        hist_cb_n = hist_pct_n = hist_pct_last = hist_pct_phase_bad = hist_allocs = hist_frees = 0; receipts = sessions_saved = recv_n = 0; memset(rcpt_type, 0, sizeof rcpt_type); memset(rcpt_id, 0, sizeof rcpt_id);
        wab_node_init(&n, "success"); a[0].key = wab_s("t"); a[0].val = wab_text("1764300000"); a[1].key = wab_s("lid"); a[1].val = wab_jid_value("123456789012345", "lid", 7); n.attrs = a; n.n_attrs = 2;
        CHECK(wab_encode_frame(&n, b, sizeof b, &l) == WAB_OK);
        r = wa_probe_sim_login(&io, b, l);
        printf("%s\n", io.result);
        CHECK(r == 1 && io.logged_in && actives == 1);
        CHECK(io.hist_received == 1 && io.hist_chats == 32 && io.msgs_received == 0 && io.msgs_failed == 0 && io.msgs_deferred == 0 && io.sessions_started == 0);
        CHECK(hist_cb_n == 1 && hist_cb_chats == 32 && hist_cb_type == 0 && hist_cb_msgs == io.hist_msgs && hist_cb_msgs > 100 && hist_cb_ms > 0);
        CHECK(hist_allocs == 3 && hist_frees == 3);                              /* window, parser, result: taken and given back */
        CHECK(hist_pct_n >= 6 && hist_pct_phase_bad == 0 && hist_pct_last == 100);  /* decrypt, parse 0..95 ascending, done 100 */
        l = vec("hist_c0_jid", jid0, 63); jid0[l] = 0; l = vec("hist_c0_name", name0, 63); name0[l] = 0;
        { uint8_t nb[4]; char nm[32]; CHECK(vec("hist_c0_n", nb, 4) == 4 && nb[3] > 0); snprintf(nm, sizeof nm, "hist_c0_m%u_text", (unsigned)nb[3] - 1); l = vec(nm, text0, 199); text0[l] = 0; }
        CHECK(strcmp(hist_c0_jid, (const char *)jid0) == 0 && strcmp(hist_c0_name, (const char *)name0) == 0 && strcmp(hist_c0_text, (const char *)text0) == 0);   /* the newest chat and its newest text */
        CHECK(receipts == 2 && io.receipts_sent == 2 && strcmp(rcpt_type[0], "sender") == 0 && strcmp(rcpt_id[0], "HIST00000000001") == 0 && strcmp(rcpt_type[1], "hist_sync") == 0 && strcmp(rcpt_id[1], "HIST00000000001") == 0);
        CHECK(stanza_acks == 9 && io.acks_sent == 9);                            /* notification + status + receipt + 6 fat notifications; the bootstrap itself is receipted, not acked */
        CHECK(io.frames_after_login == 3 + 3 + 7 + 1);
        CHECK(wa_prekeys_find(&prekeys, 5) == 0 && sessions.n == 1 && sessions_saved >= 1);   /* X3DH as responder consumed prekey 5; one session, keyed by the number */
        { sig_session *num = sig_store_get(&sessions, "4917612345678", 0, 0, 0); const sig_entry *e = num ? sig_store_entry(&sessions, num) : 0; CHECK(num && e && strcmp(e->alt, "123456789012345") == 0); }
        fat_hist = 0;
    }
    printf("%s: %d checks, %d failures\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails ? 1 : 0;
}
